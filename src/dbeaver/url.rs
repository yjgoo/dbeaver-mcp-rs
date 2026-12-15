use std::collections::HashMap;
use std::fmt;

use percent_encoding::percent_decode_str;
use thiserror::Error;
use url::Url;

use crate::dbeaver::crypto::Credentials;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslPreference {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

/// Internal connection target for PostgreSQL or MySQL.
/// Debug intentionally redacts host, port, database, username, and password.
#[derive(Clone)]
pub struct ParsedTarget {
    pub host: String,
    pub port: u16,
    pub database: Option<String>,
    pub username: String,
    pub password: String,
    pub ssl: SslPreference,
    pub current_schema: Option<String>,
    pub raw_url: Option<String>,
    /// Any embedded credentials found in the raw URL (tracked for strict redaction).
    pub url_embedded_secrets: Vec<String>,
}

impl fmt::Debug for ParsedTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ParsedTarget")
            .field("host", &"[REDACTED]")
            .field("port", &"[REDACTED]")
            .field("database", &"[REDACTED]")
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("ssl", &self.ssl)
            .finish()
    }
}

#[derive(Debug, Error)]
pub enum UrlParseError {
    #[error("missing host or invalid connection URL")]
    InvalidUrl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TargetKind {
    Postgresql,
    Mysql,
}

pub struct RawConnectionInput<'a> {
    pub kind: TargetKind,
    pub url: Option<&'a str>,
    pub host: Option<&'a str>,
    pub port: Option<&'a str>,
    pub database: Option<&'a str>,
    pub properties: &'a HashMap<String, String>,
    pub credentials: Option<&'a Credentials>,
}

/// Parse a DBeaver connection configuration (JDBC URL + structured fields + decrypted credentials)
/// into a concrete target for `sqlx`, extracting any embedded URL credentials cleanly.
pub fn parse_connection_target(input: RawConnectionInput<'_>) -> Result<ParsedTarget, UrlParseError> {
    let default_port: u16 = match input.kind {
        TargetKind::Postgresql => 5432,
        TargetKind::Mysql => 3306,
    };

    let mut host: Option<String> = input
        .host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let mut port: Option<u16> = input
        .port
        .map(str::trim)
        .and_then(|s| s.parse::<u16>().ok());
    let mut database: Option<String> = input
        .database
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);

    let mut query_params: HashMap<String, String> = HashMap::new();
    let mut url_user: Option<String> = None;
    let mut url_password: Option<String> = None;
    let mut url_embedded_secrets: Vec<String> = Vec::new();

    if let Some(raw_url) = input.url.map(str::trim).filter(|s| !s.is_empty()) {
        if let Some(parsed) = parse_jdbc_or_native_url(raw_url, input.kind) {
            if let Some(h) = parsed.host {
                host = Some(h);
            }
            if let Some(p) = parsed.port {
                port = Some(p);
            }
            if let Some(db) = parsed.database {
                database = Some(db);
            }
            if let Some(u) = parsed.user {
                if !u.is_empty() {
                    url_embedded_secrets.push(u.clone());
                    url_user = Some(u);
                }
            }
            if let Some(p) = parsed.password {
                if !p.is_empty() {
                    url_embedded_secrets.push(p.clone());
                    url_password = Some(p);
                }
            }
            query_params = parsed.params;
        }
    }

    // Check query parameters for embedded user/password
    for key in ["user", "username", "uid"] {
        if let Some(v) = get_param_ci(&query_params, key) {
            if !v.is_empty() {
                url_embedded_secrets.push(v.clone());
                if url_user.is_none() {
                    url_user = Some(v);
                }
            }
        }
    }
    for key in ["password", "pwd", "pass"] {
        if let Some(v) = get_param_ci(&query_params, key) {
            if !v.is_empty() {
                url_embedded_secrets.push(v.clone());
                if url_password.is_none() {
                    url_password = Some(v);
                }
            }
        }
    }

    // Merge driver properties from DBeaver configuration (URL params take priority, props fill gaps)
    let mut merged_props: HashMap<String, String> = HashMap::new();
    for (k, v) in input.properties {
        merged_props.insert(k.to_ascii_lowercase(), v.clone());
    }
    for (k, v) in &query_params {
        merged_props.insert(k.to_ascii_lowercase(), v.clone());
    }

    // Resolve credentials: DBeaver saved credentials take priority when non-empty; fallback to URL embedded.
    let saved_user = input
        .credentials
        .map(|c| c.user.as_str())
        .filter(|s| !s.is_empty());
    let saved_pass = input
        .credentials
        .map(|c| c.password.as_str())
        .filter(|s| !s.is_empty());

    let username = saved_user
        .map(ToOwned::to_owned)
        .or(url_user)
        .or_else(|| {
            merged_props
                .get("user")
                .or_else(|| merged_props.get("username"))
                .cloned()
        })
        .unwrap_or_default();

    let password = saved_pass
        .map(ToOwned::to_owned)
        .or(url_password)
        .or_else(|| {
            merged_props
                .get("password")
                .or_else(|| merged_props.get("pwd"))
                .cloned()
        })
        .unwrap_or_default();

    let resolved_host = host.unwrap_or_else(|| "localhost".to_string());
    if resolved_host.is_empty() {
        return Err(UrlParseError::InvalidUrl);
    }

    let ssl = resolve_ssl_preference(input.kind, &merged_props);
    let current_schema = merged_props
        .get("currentschema")
        .or_else(|| merged_props.get("search_path"))
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty());

    Ok(ParsedTarget {
        host: resolved_host,
        port: port.unwrap_or(default_port),
        database,
        username,
        password,
        ssl,
        current_schema,
        raw_url: input.url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        url_embedded_secrets,
    })
}

struct ExtractedUrl {
    host: Option<String>,
    port: Option<u16>,
    database: Option<String>,
    user: Option<String>,
    password: Option<String>,
    params: HashMap<String, String>,
}

fn parse_jdbc_or_native_url(raw: &str, kind: TargetKind) -> Option<ExtractedUrl> {
    let stripped = raw.strip_prefix("jdbc:").unwrap_or(raw);

    // Handle subprotocols like mysql:loadbalance://, mysql:replication://, postgresql:
    let normalized = if let Some(rest) = stripped.strip_prefix("postgresql://") {
        format!("postgresql://{rest}")
    } else if let Some(rest) = stripped.strip_prefix("postgres://") {
        format!("postgresql://{rest}")
    } else if let Some(rest) = stripped.strip_prefix("postgresql:") {
        // Short form `jdbc:postgresql:mydb` or `jdbc:postgresql:mydb?sslmode=require`
        let (db_part, query_part) = rest.split_once('?').unwrap_or((rest, ""));
        let db_clean = db_part.trim_start_matches('/');
        if query_part.is_empty() {
            format!("postgresql://localhost/{db_clean}")
        } else {
            format!("postgresql://localhost/{db_clean}?{query_part}")
        }
    } else if let Some(rest) = stripped.strip_prefix("mysql://") {
        format!("mysql://{rest}")
    } else if let Some(rest) = stripped.strip_prefix("mariadb://") {
        format!("mysql://{rest}")
    } else if let Some(rest) = stripped.strip_prefix("mysql:loadbalance://") {
        format!("mysql://{rest}")
    } else if let Some(rest) = stripped.strip_prefix("mysql:replication://") {
        format!("mysql://{rest}")
    } else if let Some(rest) = stripped.strip_prefix("mysql:") {
        let (db_part, query_part) = rest.split_once('?').unwrap_or((rest, ""));
        let db_clean = db_part.trim_start_matches('/');
        if query_part.is_empty() {
            format!("mysql://localhost/{db_clean}")
        } else {
            format!("mysql://localhost/{db_clean}?{query_part}")
        }
    } else if stripped.contains("://") {
        stripped.to_string()
    } else {
        let scheme = match kind {
            TargetKind::Postgresql => "postgresql",
            TargetKind::Mysql => "mysql",
        };
        format!("{scheme}://{stripped}")
    };

    // Handle multi-host failover lists like `scheme://host1:3306,host2:3306/db`
    let normalized_single_host = collapse_multi_host(&normalized);

    let parsed = Url::parse(&normalized_single_host).ok()?;

    let host = parsed.host_str().map(|h| {
        // Strip IPv6 brackets if present
        h.trim_start_matches('[').trim_end_matches(']').to_string()
    });
    let port = parsed.port();

    let db_path = parsed.path().trim_start_matches('/');
    let database = if db_path.is_empty() {
        None
    } else {
        Some(
            percent_decode_str(db_path)
                .decode_utf8_lossy()
                .into_owned(),
        )
    };

    let user = if parsed.username().is_empty() {
        None
    } else {
        Some(
            percent_decode_str(parsed.username())
                .decode_utf8_lossy()
                .into_owned(),
        )
    };

    let password = parsed.password().map(|p| {
        percent_decode_str(p).decode_utf8_lossy().into_owned()
    });

    let mut params = HashMap::new();
    for (k, v) in parsed.query_pairs() {
        params.insert(k.into_owned(), v.into_owned());
    }

    Some(ExtractedUrl {
        host,
        port,
        database,
        user,
        password,
        params,
    })
}

fn collapse_multi_host(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let authority_start = scheme_end + 3;
    let rest = &url[authority_start..];
    let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];

    // Preserve optional userinfo@
    let (userinfo, hosts_part) = match authority.rfind('@') {
        Some(idx) => (&authority[..=idx], &authority[idx + 1..]),
        None => ("", authority),
    };

    if let Some((first_host, _)) = hosts_part.split_once(',') {
        format!("{}{}{}{}", &url[..authority_start], userinfo, first_host, suffix)
    } else {
        url.to_string()
    }
}

fn get_param_ci(map: &HashMap<String, String>, key: &str) -> Option<String> {
    map.iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
        .map(|(_, v)| v.clone())
}

fn resolve_ssl_preference(kind: TargetKind, props: &HashMap<String, String>) -> SslPreference {
    if let Some(mode) = props.get("sslmode") {
        return match mode.trim().to_ascii_lowercase().as_str() {
            "disable" | "disabled" | "false" | "off" => SslPreference::Disable,
            "allow" | "prefer" | "preferred" => SslPreference::Prefer,
            "require" | "required" => SslPreference::Require,
            "verify-ca" | "verify_ca" => SslPreference::VerifyCa,
            "verify-full" | "verify_full" | "verify_identity" | "verify-identity" => {
                SslPreference::VerifyFull
            }
            _ => SslPreference::Prefer,
        };
    }

    match kind {
        TargetKind::Postgresql => {
            if let Some(ssl) = props.get("ssl") {
                return match ssl.trim().to_ascii_lowercase().as_str() {
                    "true" | "1" | "yes" | "on" => SslPreference::Require,
                    "false" | "0" | "no" | "off" => SslPreference::Disable,
                    _ => SslPreference::Prefer,
                };
            }
            SslPreference::Prefer
        }
        TargetKind::Mysql => {
            if let Some(use_ssl) = props.get("usessl") {
                return match use_ssl.trim().to_ascii_lowercase().as_str() {
                    "false" | "0" | "no" | "off" => SslPreference::Disable,
                    "true" | "1" | "yes" | "on" => SslPreference::Require,
                    _ => SslPreference::Prefer,
                };
            }
            SslPreference::Prefer
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mysql_jdbc_url_with_embedded_password() {
        let props = HashMap::new();
        let target = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Mysql,
            url: Some("jdbc:mysql://db.internal.example:3307/orders?useSSL=false&user=app_ro&password=p%40ss%26word&serverTimezone=UTC"),
            host: None,
            port: None,
            database: None,
            properties: &props,
            credentials: None,
        })
        .expect("should parse");

        assert_eq!(target.host, "db.internal.example");
        assert_eq!(target.port, 3307);
        assert_eq!(target.database.as_deref(), Some("orders"));
        assert_eq!(target.username, "app_ro");
        assert_eq!(target.password, "p@ss&word");
        assert_eq!(target.ssl, SslPreference::Disable);
        assert!(target.url_embedded_secrets.contains(&"p@ss&word".to_string()));
        assert!(target.url_embedded_secrets.contains(&"app_ro".to_string()));

        // Debug output must redact everything
        let dbg = format!("{target:?}");
        assert!(!dbg.contains("db.internal.example"));
        assert!(!dbg.contains("p@ss&word"));
        assert!(!dbg.contains("app_ro"));
    }

    #[test]
    fn parses_postgres_jdbc_url_with_userinfo_and_sslmode() {
        let props = HashMap::new();
        let target = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Postgresql,
            url: Some("jdbc:postgresql://neondb_owner:npg_Secret123@ep-cool.us-east-2.aws.neon.tech/neondb?sslmode=require&currentSchema=public"),
            host: None,
            port: None,
            database: None,
            properties: &props,
            credentials: None,
        })
        .expect("should parse");

        assert_eq!(target.host, "ep-cool.us-east-2.aws.neon.tech");
        assert_eq!(target.port, 5432);
        assert_eq!(target.database.as_deref(), Some("neondb"));
        assert_eq!(target.username, "neondb_owner");
        assert_eq!(target.password, "npg_Secret123");
        assert_eq!(target.ssl, SslPreference::Require);
        assert_eq!(target.current_schema.as_deref(), Some("public"));
    }

    #[test]
    fn saved_credentials_override_empty_url_creds_and_fallback_fields_work() {
        let mut props = HashMap::new();
        props.insert("sslMode".to_string(), "PREFERRED".to_string());
        let creds = Credentials {
            user: "saved_user".to_string(),
            password: "saved_password".to_string(),
        };
        let target = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Mysql,
            url: None,
            host: Some("127.0.0.1"),
            port: Some("3308"),
            database: Some("analytics"),
            properties: &props,
            credentials: Some(&creds),
        })
        .expect("should parse");

        assert_eq!(target.host, "127.0.0.1");
        assert_eq!(target.port, 3308);
        assert_eq!(target.database.as_deref(), Some("analytics"));
        assert_eq!(target.username, "saved_user");
        assert_eq!(target.password, "saved_password");
        assert_eq!(target.ssl, SslPreference::Prefer);
    }

    #[test]
    fn handles_multi_host_failover_url() {
        let props = HashMap::new();
        let target = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Postgresql,
            url: Some("jdbc:postgresql://pg1.example:5432,pg2.example:5433/appdb"),
            host: None,
            port: None,
            database: None,
            properties: &props,
            credentials: None,
        })
        .expect("should parse");

        assert_eq!(target.host, "pg1.example");
        assert_eq!(target.port, 5432);
        assert_eq!(target.database.as_deref(), Some("appdb"));
    }
}
