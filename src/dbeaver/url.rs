use std::collections::HashMap;
use std::fmt;
use std::path::PathBuf;
use std::sync::OnceLock;

use percent_encoding::percent_decode_str;
use regex::Regex;
use thiserror::Error;
use url::Url;

use crate::dbeaver::crypto::Credentials;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleServiceKind {
    ServiceName,
    Sid,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SslPreference {
    Disable,
    Prefer,
    Require,
    VerifyCa,
    VerifyFull,
}

/// Internal connection target for PostgreSQL, MySQL, Oracle, SQL Server, or SQLite.
/// Debug intentionally redacts host, port, database, username, password, and local paths.
#[derive(Clone)]
pub struct ParsedTarget {
    pub host: String,
    pub port: u16,
    pub database: Option<String>,
    pub oracle_service_kind: Option<OracleServiceKind>,
    pub instance_name: Option<String>,
    pub trust_server_certificate: bool,
    pub encrypt_strict: bool,
    pub sqlite_path: Option<PathBuf>,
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
            .field("sqlite_path", &self.sqlite_path.as_ref().map(|_| "[REDACTED]"))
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
    Oracle,
    SqlServer,
    Sqlite,
}

pub struct RawConnectionInput<'a> {
    pub kind: TargetKind,
    pub url: Option<&'a str>,
    pub host: Option<&'a str>,
    pub port: Option<&'a str>,
    pub database: Option<&'a str>,
    pub properties: &'a HashMap<String, String>,
    pub provider_properties: &'a HashMap<String, String>,
    pub credentials: Option<&'a Credentials>,
}

/// Parse a DBeaver connection configuration (JDBC URL + structured fields + decrypted credentials)
/// into a concrete native target for PostgreSQL, MySQL, Oracle, SQL Server, or SQLite.
pub fn parse_connection_target(input: RawConnectionInput<'_>) -> Result<ParsedTarget, UrlParseError> {
    match input.kind {
        TargetKind::Oracle => return parse_oracle_target(input),
        TargetKind::SqlServer => return parse_sqlserver_target(input),
        TargetKind::Sqlite => return parse_sqlite_target(input),
        TargetKind::Postgresql | TargetKind::Mysql => {}
    }

    let default_port: u16 = match input.kind {
        TargetKind::Postgresql => 5432,
        TargetKind::Mysql => 3306,
        TargetKind::Oracle => 1521,
        TargetKind::SqlServer => 1433,
        TargetKind::Sqlite => 0,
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
        oracle_service_kind: None,
        instance_name: None,
        trust_server_certificate: false,
        encrypt_strict: false,
        sqlite_path: None,
        username,
        password,
        ssl,
        current_schema,
        raw_url: input.url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        url_embedded_secrets,
    })
}

/// Parse Oracle JDBC URLs (`jdbc:oracle:thin:@//host:port/service`, `jdbc:oracle:thin:@host:port:sid`,
/// `jdbc:oracle:thin:@tcps://host:port/service`, `jdbc:oracle:thin:@(DESCRIPTION=...)`) and DBeaver fields.
fn parse_oracle_target(input: RawConnectionInput<'_>) -> Result<ParsedTarget, UrlParseError> {
    const DEFAULT_ORACLE_PORT: u16 = 1521;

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

    let mut service_kind: Option<OracleServiceKind> = input
        .provider_properties
        .get("@dbeaver-sid-service@")
        .map(|v| {
            if v.trim().eq_ignore_ascii_case("SID") {
                OracleServiceKind::Sid
            } else {
                OracleServiceKind::ServiceName
            }
        });

    let mut ssl = SslPreference::Disable;
    let mut url_user: Option<String> = None;
    let mut url_password: Option<String> = None;
    let mut url_embedded_secrets: Vec<String> = Vec::new();

    if let Some(raw_url) = input.url.map(str::trim).filter(|s| !s.is_empty()) {
        // Strip `jdbc:oracle:thin:` or `jdbc:oracle:oci:` prefix
        let after_prefix = raw_url
            .strip_prefix("jdbc:oracle:thin:")
            .or_else(|| raw_url.strip_prefix("jdbc:oracle:oci:"))
            .or_else(|| raw_url.strip_prefix("jdbc:oracle:oci8:"))
            .unwrap_or(raw_url);

        // Optional inline `user/pass@target` before `@`
        let target_part = if let Some((creds_part, rest)) = after_prefix.split_once('@') {
            if !creds_part.is_empty() {
                if let Some((u, p)) = creds_part.split_once('/') {
                    if !u.is_empty() {
                        url_embedded_secrets.push(u.to_string());
                        url_user = Some(u.to_string());
                    }
                    if !p.is_empty() {
                        url_embedded_secrets.push(p.to_string());
                        url_password = Some(p.to_string());
                    }
                } else {
                    url_embedded_secrets.push(creds_part.to_string());
                    url_user = Some(creds_part.to_string());
                }
            }
            rest.trim()
        } else {
            after_prefix.trim()
        };

        if target_part.starts_with('(') {
            // TNS connect descriptor: `(DESCRIPTION=(ADDRESS=(PROTOCOL=TCP)(HOST=...)(PORT=...))(CONNECT_DATA=(SERVICE_NAME=...)))`
            if let Some(proto) = extract_tns_param(target_part, "PROTOCOL") {
                if proto.eq_ignore_ascii_case("TCPS") {
                    ssl = SslPreference::Require;
                }
            }
            if let Some(h) = extract_tns_param(target_part, "HOST") {
                host = Some(h);
            }
            if let Some(p) = extract_tns_param(target_part, "PORT")
                .and_then(|s| s.parse::<u16>().ok())
            {
                port = Some(p);
            }
            if let Some(svc) = extract_tns_param(target_part, "SERVICE_NAME") {
                database = Some(svc);
                service_kind = Some(OracleServiceKind::ServiceName);
            } else if let Some(sid) = extract_tns_param(target_part, "SID") {
                database = Some(sid);
                service_kind = Some(OracleServiceKind::Sid);
            }
        } else {
            // EZConnect or legacy SID format
            let cleaned = if let Some(rest) = target_part.strip_prefix("tcps://") {
                ssl = SslPreference::Require;
                rest
            } else if let Some(rest) = target_part.strip_prefix("tcp://") {
                rest
            } else if let Some(rest) = target_part.strip_prefix("//") {
                rest
            } else {
                target_part
            };

            // Strip optional query string (e.g., `?wallet_location=...`)
            let (addr_and_svc, query_str) = cleaned.split_once('?').unwrap_or((cleaned, ""));
            if query_str.to_ascii_lowercase().contains("ssl=true")
                || query_str.to_ascii_lowercase().contains("protocol=tcps")
            {
                ssl = SslPreference::Require;
            }

            if let Some((host_port, svc_raw)) = addr_and_svc.split_once('/') {
                // `host[:port]/service_name`
                let (h, p) = split_host_port(host_port);
                if let Some(h) = h {
                    host = Some(h);
                }
                if let Some(p) = p {
                    port = Some(p);
                }
                let svc = svc_raw.split(':').next().unwrap_or(svc_raw).trim();
                if !svc.is_empty() {
                    database = Some(svc.to_string());
                    service_kind = Some(OracleServiceKind::ServiceName);
                }
            } else {
                // Legacy colon form: `host:port:SID` or `host:SID`
                let parts: Vec<&str> = addr_and_svc.split(':').collect();
                match parts.as_slice() {
                    [h, p, sid] if !h.is_empty() && !sid.is_empty() => {
                        host = Some((*h).to_string());
                        if let Ok(parsed_port) = p.parse::<u16>() {
                            port = Some(parsed_port);
                        }
                        database = Some((*sid).to_string());
                        service_kind = Some(OracleServiceKind::Sid);
                    }
                    [h, second] if !h.is_empty() && !second.is_empty() => {
                        host = Some((*h).to_string());
                        if let Ok(parsed_port) = second.parse::<u16>() {
                            port = Some(parsed_port);
                        } else {
                            database = Some((*second).to_string());
                            service_kind = Some(OracleServiceKind::Sid);
                        }
                    }
                    [h] if !h.is_empty() => {
                        host = Some((*h).to_string());
                    }
                    _ => {}
                }
            }
        }
    }

    // Check DBeaver driver properties for SSL / protocol overrides
    for (k, v) in input.properties {
        let kl = k.to_ascii_lowercase();
        if (kl == "oracle.net.ssl_version" || kl == "ssl" || kl == "usessl")
            && !v.trim().is_empty()
            && !v.trim().eq_ignore_ascii_case("false")
        {
            ssl = SslPreference::Require;
        }
    }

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
        .unwrap_or_default();
    let password = saved_pass
        .map(ToOwned::to_owned)
        .or(url_password)
        .unwrap_or_default();

    let resolved_host = host.unwrap_or_else(|| "localhost".to_string());
    if resolved_host.is_empty() || database.as_deref().unwrap_or("").is_empty() {
        return Err(UrlParseError::InvalidUrl);
    }

    Ok(ParsedTarget {
        host: resolved_host,
        port: port.unwrap_or(DEFAULT_ORACLE_PORT),
        database,
        oracle_service_kind: Some(service_kind.unwrap_or(OracleServiceKind::ServiceName)),
        instance_name: None,
        trust_server_certificate: false,
        encrypt_strict: false,
        sqlite_path: None,
        username,
        password,
        ssl,
        current_schema: None,
        raw_url: input.url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        url_embedded_secrets,
    })
}

/// Parse SQL Server JDBC URLs (`jdbc:sqlserver://host[\instance][:port];databaseName=...` and
/// `jdbc:jtds:sqlserver://host[:port][/db];...`) together with DBeaver structured fields.
fn parse_sqlserver_target(input: RawConnectionInput<'_>) -> Result<ParsedTarget, UrlParseError> {
    const DEFAULT_MSSQL_PORT: u16 = 1433;
    const SQL_BROWSER_PORT: u16 = 1434;

    let mut host: Option<String> = input
        .host
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let mut port: Option<u16> = input
        .port
        .map(str::trim)
        .and_then(|s| s.parse::<u16>().ok())
        .filter(|&p| p > 0);
    let mut database: Option<String> = input
        .database
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned);
    let mut instance_name: Option<String> = None;

    // Extract inline `host\instance` from structured `host` if present
    if let Some(h) = host.clone() {
        if let Some((h_part, inst_part)) = h.split_once('\\') {
            if !h_part.trim().is_empty() {
                host = Some(h_part.trim().to_string());
            }
            if !inst_part.trim().is_empty() {
                instance_name = Some(inst_part.trim().to_string());
            }
        }
    }

    let mut url_params: HashMap<String, String> = HashMap::new();
    let mut url_user: Option<String> = None;
    let mut url_password: Option<String> = None;
    let mut url_embedded_secrets: Vec<String> = Vec::new();

    if let Some(raw_url) = input.url.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw_url.to_ascii_lowercase();
        if lower.starts_with("jdbc:jtds:sqlserver://") {
            let rest = &raw_url["jdbc:jtds:sqlserver://".len()..];
            let (head, params_part) = rest.split_once(';').unwrap_or((rest, ""));
            let (host_port, db_part) = head.split_once('/').unwrap_or((head, ""));
            let (h, p) = split_host_port(host_port);
            if let Some(h) = h {
                host = Some(h);
            }
            if let Some(p) = p {
                port = Some(p);
            }
            if !db_part.trim().is_empty() {
                database = Some(db_part.trim().to_string());
            }
            url_params = parse_sqlserver_params(params_part);
        } else {
            // Standard Microsoft JDBC URL: `jdbc:sqlserver://[serverName[\instanceName][:portNumber]][;property=value...]`
            let rest = if lower.starts_with("jdbc:sqlserver://") {
                &raw_url["jdbc:sqlserver://".len()..]
            } else if lower.starts_with("sqlserver://") {
                &raw_url["sqlserver://".len()..]
            } else if lower.starts_with("mssql://") {
                &raw_url["mssql://".len()..]
            } else {
                raw_url
            };

            let (head, params_part) = rest.split_once(';').unwrap_or((rest, ""));
            let head = head.trim();
            if !head.is_empty() {
                if let Some((h_part, inst_and_port)) = head.split_once('\\') {
                    if !h_part.trim().is_empty() {
                        host = Some(h_part.trim().to_string());
                    }
                    let (inst, p) = split_host_port(inst_and_port);
                    if let Some(inst) = inst.filter(|s| !s.is_empty()) {
                        instance_name = Some(inst);
                    }
                    if let Some(p) = p {
                        port = Some(p);
                    }
                } else {
                    let (h, p) = split_host_port(head);
                    if let Some(h) = h {
                        host = Some(h);
                    }
                    if let Some(p) = p {
                        port = Some(p);
                    }
                }
            }
            url_params = parse_sqlserver_params(params_part);
        }
    }

    // Merge DBeaver properties + URL params (URL params take priority)
    let mut merged: HashMap<String, String> = HashMap::new();
    for (k, v) in input.properties {
        merged.insert(k.to_ascii_lowercase(), v.clone());
    }
    for (k, v) in &url_params {
        merged.insert(k.to_ascii_lowercase(), v.clone());
    }

    if let Some(s) = merged
        .get("servername")
        .or_else(|| merged.get("server"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        if let Some((h_part, inst_part)) = s.split_once('\\') {
            if !h_part.trim().is_empty() {
                host = Some(h_part.trim().to_string());
            }
            if !inst_part.trim().is_empty() {
                instance_name = Some(inst_part.trim().to_string());
            }
        } else {
            host = Some(s.to_string());
        }
    }
    if let Some(p) = merged
        .get("portnumber")
        .or_else(|| merged.get("port"))
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
    {
        port = Some(p);
    }
    if let Some(inst) = merged
        .get("instancename")
        .or_else(|| merged.get("instance"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        instance_name = Some(inst.to_string());
    }
    if let Some(db) = merged
        .get("databasename")
        .or_else(|| merged.get("database"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
    {
        database = Some(db.to_string());
    }

    for key in ["user", "username", "uid"] {
        if let Some(v) = get_param_ci(&url_params, key) {
            if !v.is_empty() {
                url_embedded_secrets.push(v.clone());
                if url_user.is_none() {
                    url_user = Some(v);
                }
            }
        }
    }
    for key in ["password", "pwd", "pass"] {
        if let Some(v) = get_param_ci(&url_params, key) {
            if !v.is_empty() {
                url_embedded_secrets.push(v.clone());
                if url_password.is_none() {
                    url_password = Some(v);
                }
            }
        }
    }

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
            merged
                .get("user")
                .or_else(|| merged.get("username"))
                .cloned()
        })
        .unwrap_or_default();

    let password = saved_pass
        .map(ToOwned::to_owned)
        .or(url_password)
        .or_else(|| {
            merged
                .get("password")
                .or_else(|| merged.get("pwd"))
                .cloned()
        })
        .unwrap_or_default();

    let mut encrypt_strict = false;
    let ssl = if let Some(enc) = merged.get("encrypt").or_else(|| merged.get("ssl")) {
        match enc.trim().to_ascii_lowercase().as_str() {
            "strict" => {
                encrypt_strict = true;
                SslPreference::Require
            }
            "true" | "1" | "yes" | "mandatory" | "require" | "required" | "authenticate" => {
                SslPreference::Require
            }
            "false" | "0" | "no" | "off" | "disable" | "disabled" => SslPreference::Disable,
            "optional" | "request" | "prefer" | "preferred" => SslPreference::Prefer,
            _ => SslPreference::Prefer,
        }
    } else {
        SslPreference::Prefer
    };

    let trust_server_certificate = merged
        .get("trustservercertificate")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
        .unwrap_or(false);

    let resolved_host = host.unwrap_or_else(|| "localhost".to_string());
    if resolved_host.is_empty() {
        return Err(UrlParseError::InvalidUrl);
    }

    // If a named instance is set without an explicit TCP port, use SQL Browser UDP port 1434.
    let resolved_port = match (port, &instance_name) {
        (Some(p), _) => p,
        (None, Some(_)) => SQL_BROWSER_PORT,
        (None, None) => DEFAULT_MSSQL_PORT,
    };

    Ok(ParsedTarget {
        host: resolved_host,
        port: resolved_port,
        database,
        oracle_service_kind: None,
        instance_name,
        trust_server_certificate,
        encrypt_strict,
        sqlite_path: None,
        username,
        password,
        ssl,
        current_schema: None,
        raw_url: input.url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        url_embedded_secrets,
    })
}

/// Parse semicolon-delimited SQL Server JDBC properties, handling `{...}` escaped values (`}}` -> `}`).
fn parse_sqlserver_params(params: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    let bytes = params.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    while i < len {
        while i < len && (bytes[i] == b';' || bytes[i].is_ascii_whitespace()) {
            i += 1;
        }
        if i >= len {
            break;
        }
        let key_start = i;
        while i < len && bytes[i] != b'=' && bytes[i] != b';' {
            i += 1;
        }
        let key = params[key_start..i].trim();
        if i >= len || bytes[i] == b';' {
            continue;
        }
        i += 1; // skip '='
        while i < len && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let val = if i < len && bytes[i] == b'{' {
            i += 1;
            let mut buf = String::new();
            while i < len {
                if bytes[i] == b'}' {
                    if i + 1 < len && bytes[i + 1] == b'}' {
                        buf.push('}');
                        i += 2;
                        continue;
                    }
                    i += 1;
                    break;
                }
                let ch = params[i..].chars().next().unwrap();
                buf.push(ch);
                i += ch.len_utf8();
            }
            while i < len && bytes[i] != b';' {
                i += 1;
            }
            buf
        } else {
            let val_start = i;
            while i < len && bytes[i] != b';' {
                i += 1;
            }
            params[val_start..i].trim().to_string()
        };

        if !key.is_empty() {
            map.insert(key.to_string(), val);
        }
    }

    map
}

/// Parse SQLite JDBC URLs (`jdbc:sqlite:/path/to.db`, `jdbc:sqlite:C:\path\to.db`,
/// `jdbc:sqlite:file:/path/to.db?mode=ro`) or DBeaver structured `database` file path.
fn parse_sqlite_target(input: RawConnectionInput<'_>) -> Result<ParsedTarget, UrlParseError> {
    let mut raw_path: Option<String> = None;

    if let Some(raw_url) = input.url.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw_url.to_ascii_lowercase();
        let after = if lower.starts_with("jdbc:sqlite:") {
            &raw_url["jdbc:sqlite:".len()..]
        } else if lower.starts_with("sqlite://") {
            &raw_url["sqlite://".len()..]
        } else if lower.starts_with("sqlite:") {
            &raw_url["sqlite:".len()..]
        } else {
            raw_url
        };

        let cleaned = after.trim();
        let (path_only, is_file_uri) = if cleaned.to_ascii_lowercase().starts_with("file:") {
            let without_scheme = &cleaned[5..];
            let without_query = without_scheme
                .split_once('?')
                .map(|(p, _)| p)
                .unwrap_or(without_scheme);
            (without_query, true)
        } else {
            (cleaned, false)
        };

        let decoded = if is_file_uri {
            percent_decode_str(path_only).decode_utf8_lossy().into_owned()
        } else {
            path_only.to_string()
        };

        // Strip leading `//localhost/` or `/` before Windows drive letter (`file:///C:/...` -> `C:/...`)
        let normalized = normalize_sqlite_file_path(&decoded);
        if !normalized.is_empty() {
            raw_path = Some(normalized);
        }
    }

    if raw_path.is_none() {
        raw_path = input
            .database
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(normalize_sqlite_file_path);
    }

    let Some(path_str) = raw_path.filter(|s| !s.is_empty()) else {
        return Err(UrlParseError::InvalidUrl);
    };

    if path_str.eq_ignore_ascii_case(":memory:") {
        return Err(UrlParseError::InvalidUrl);
    }

    Ok(ParsedTarget {
        host: "localhost".to_string(),
        port: 0,
        database: Some(path_str.clone()),
        oracle_service_kind: None,
        instance_name: None,
        trust_server_certificate: false,
        encrypt_strict: false,
        sqlite_path: Some(PathBuf::from(&path_str)),
        username: String::new(),
        password: String::new(),
        ssl: SslPreference::Disable,
        current_schema: None,
        raw_url: input.url.map(|s| s.trim().to_string()).filter(|s| !s.is_empty()),
        url_embedded_secrets: Vec::new(),
    })
}

fn normalize_sqlite_file_path(raw: &str) -> String {
    let mut s = raw.trim().to_string();
    if let Some(rest) = s.strip_prefix("//localhost/") {
        s = format!("/{rest}");
    }
    // Handle URI-encoded Windows drive path like `/C:/Users/db.sqlite`
    let bytes = s.as_bytes();
    if bytes.len() >= 3 && bytes[0] == b'/' && bytes[1].is_ascii_alphabetic() && bytes[2] == b':' {
        s = s[1..].to_string();
    }
    s
}

fn split_host_port(host_port: &str) -> (Option<String>, Option<u16>) {
    let trimmed = host_port.trim();
    if trimmed.is_empty() {
        return (None, None);
    }
    if let Some(rest) = trimmed.strip_prefix('[') {
        if let Some((ipv6, after)) = rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (Some(ipv6.to_string()), port);
        }
    }
    if let Some((h, p)) = trimmed.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return (
                (!h.is_empty()).then(|| h.to_string()),
                Some(port),
            );
        }
    }
    (Some(trimmed.to_string()), None)
}

fn extract_tns_param(descriptor: &str, key: &str) -> Option<String> {
    static RE_HOST: OnceLock<Regex> = OnceLock::new();
    static RE_PORT: OnceLock<Regex> = OnceLock::new();
    static RE_PROTO: OnceLock<Regex> = OnceLock::new();
    static RE_SERVICE: OnceLock<Regex> = OnceLock::new();
    static RE_SID: OnceLock<Regex> = OnceLock::new();

    let re = match key {
        "HOST" => RE_HOST.get_or_init(|| Regex::new(r"(?i)\(\s*HOST\s*=\s*([^)\s]+)\s*\)").unwrap()),
        "PORT" => RE_PORT.get_or_init(|| Regex::new(r"(?i)\(\s*PORT\s*=\s*([^)\s]+)\s*\)").unwrap()),
        "PROTOCOL" => {
            RE_PROTO.get_or_init(|| Regex::new(r"(?i)\(\s*PROTOCOL\s*=\s*([^)\s]+)\s*\)").unwrap())
        }
        "SERVICE_NAME" => RE_SERVICE
            .get_or_init(|| Regex::new(r"(?i)\(\s*SERVICE_NAME\s*=\s*([^)\s]+)\s*\)").unwrap()),
        "SID" => RE_SID.get_or_init(|| Regex::new(r"(?i)\(\s*SID\s*=\s*([^)\s]+)\s*\)").unwrap()),
        _ => return None,
    };

    re.captures(descriptor)
        .and_then(|c| c.get(1))
        .map(|m| m.as_str().trim().to_string())
        .filter(|s| !s.is_empty())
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
            TargetKind::Oracle => "oracle",
            TargetKind::SqlServer => "sqlserver",
            TargetKind::Sqlite => "sqlite",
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
        TargetKind::Oracle | TargetKind::SqlServer | TargetKind::Sqlite => SslPreference::Disable,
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
            provider_properties: &props,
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
            provider_properties: &props,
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
            provider_properties: &HashMap::new(),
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
            provider_properties: &props,
            credentials: None,
        })
        .expect("should parse");

        assert_eq!(target.host, "pg1.example");
        assert_eq!(target.port, 5432);
        assert_eq!(target.database.as_deref(), Some("appdb"));
    }

    #[test]
    fn parses_oracle_service_sid_tns_and_embedded_credentials() {
        let empty = HashMap::new();

        // 1. EZConnect Service Name + embedded user/pass
        let svc = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Oracle,
            url: Some("jdbc:oracle:thin:ora_ro/OraSecret!1@//ora-db.internal:1521/FREEPDB1"),
            host: None,
            port: None,
            database: None,
            properties: &empty,
            provider_properties: &empty,
            credentials: None,
        })
        .expect("service url should parse");
        assert_eq!(svc.host, "ora-db.internal");
        assert_eq!(svc.port, 1521);
        assert_eq!(svc.database.as_deref(), Some("FREEPDB1"));
        assert_eq!(svc.oracle_service_kind, Some(OracleServiceKind::ServiceName));
        assert_eq!(svc.username, "ora_ro");
        assert_eq!(svc.password, "OraSecret!1");
        assert_eq!(svc.ssl, SslPreference::Disable);
        assert!(svc.url_embedded_secrets.contains(&"OraSecret!1".to_string()));

        // 2. Legacy SID URL
        let sid = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Oracle,
            url: Some("jdbc:oracle:thin:@ora-legacy.internal:1522:ORCL"),
            host: None,
            port: None,
            database: None,
            properties: &empty,
            provider_properties: &empty,
            credentials: None,
        })
        .expect("sid url should parse");
        assert_eq!(sid.host, "ora-legacy.internal");
        assert_eq!(sid.port, 1522);
        assert_eq!(sid.database.as_deref(), Some("ORCL"));
        assert_eq!(sid.oracle_service_kind, Some(OracleServiceKind::Sid));

        // 3. TNS descriptor with TCPS (TLS)
        let tns = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Oracle,
            url: Some("jdbc:oracle:thin:@(DESCRIPTION=(ADDRESS=(PROTOCOL=TCPS)(HOST=ora-tls.internal)(PORT=2484))(CONNECT_DATA=(SERVICE_NAME=PROD_PDB)))"),
            host: None,
            port: None,
            database: None,
            properties: &empty,
            provider_properties: &empty,
            credentials: None,
        })
        .expect("tns descriptor should parse");
        assert_eq!(tns.host, "ora-tls.internal");
        assert_eq!(tns.port, 2484);
        assert_eq!(tns.database.as_deref(), Some("PROD_PDB"));
        assert_eq!(tns.oracle_service_kind, Some(OracleServiceKind::ServiceName));
        assert_eq!(tns.ssl, SslPreference::Require);

        // 4. Structured DBeaver fields with @dbeaver-sid-service@ = SID
        let mut prov_props = HashMap::new();
        prov_props.insert("@dbeaver-sid-service@".to_string(), "SID".to_string());
        let structured = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Oracle,
            url: None,
            host: Some("10.0.2.10"),
            port: Some("1521"),
            database: Some("XE"),
            properties: &empty,
            provider_properties: &prov_props,
            credentials: None,
        })
        .expect("structured oracle fields should parse");
        assert_eq!(structured.host, "10.0.2.10");
        assert_eq!(structured.database.as_deref(), Some("XE"));
        assert_eq!(structured.oracle_service_kind, Some(OracleServiceKind::Sid));
    }

    #[test]
    fn parses_sqlserver_jdbc_jtds_named_instance_and_escaped_password() {
        let empty = HashMap::new();

        // 1. Standard Microsoft JDBC URL with escaped password & trustServerCertificate
        let ms = parse_connection_target(RawConnectionInput {
            kind: TargetKind::SqlServer,
            url: Some("jdbc:sqlserver://sql.corp.internal:1433;databaseName=SalesDB;encrypt=true;trustServerCertificate=true;user=mssql_ro;password={P;ass}}Word!}"),
            host: None,
            port: None,
            database: None,
            properties: &empty,
            provider_properties: &empty,
            credentials: None,
        })
        .expect("mssql url should parse");
        assert_eq!(ms.host, "sql.corp.internal");
        assert_eq!(ms.port, 1433);
        assert_eq!(ms.database.as_deref(), Some("SalesDB"));
        assert_eq!(ms.username, "mssql_ro");
        assert_eq!(ms.password, "P;ass}Word!");
        assert_eq!(ms.ssl, SslPreference::Require);
        assert!(ms.trust_server_certificate);
        assert!(!ms.encrypt_strict);
        assert!(ms.url_embedded_secrets.contains(&"P;ass}Word!".to_string()));

        // 2. Named instance without explicit port -> defaults to SQL Browser 1434
        let named = parse_connection_target(RawConnectionInput {
            kind: TargetKind::SqlServer,
            url: Some("jdbc:sqlserver://win-sql\\SQLEXPRESS;databaseName=Inventory;encrypt=strict"),
            host: None,
            port: None,
            database: None,
            properties: &empty,
            provider_properties: &empty,
            credentials: None,
        })
        .expect("named instance url should parse");
        assert_eq!(named.host, "win-sql");
        assert_eq!(named.instance_name.as_deref(), Some("SQLEXPRESS"));
        assert_eq!(named.port, 1434);
        assert_eq!(named.database.as_deref(), Some("Inventory"));
        assert!(named.encrypt_strict);

        // 3. jTDS URL
        let jtds = parse_connection_target(RawConnectionInput {
            kind: TargetKind::SqlServer,
            url: Some("jdbc:jtds:sqlserver://legacy-sql.internal:1433/ERP;ssl=off"),
            host: None,
            port: None,
            database: None,
            properties: &empty,
            provider_properties: &empty,
            credentials: None,
        })
        .expect("jtds url should parse");
        assert_eq!(jtds.host, "legacy-sql.internal");
        assert_eq!(jtds.port, 1433);
        assert_eq!(jtds.database.as_deref(), Some("ERP"));
        assert_eq!(jtds.ssl, SslPreference::Disable);
    }

    #[test]
    fn parses_sqlite_jdbc_and_file_uri_and_rejects_memory() {
        let empty = HashMap::new();

        let unix = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Sqlite,
            url: Some("jdbc:sqlite:/var/data/app.sqlite"),
            host: None,
            port: None,
            database: None,
            properties: &empty,
            provider_properties: &empty,
            credentials: None,
        })
        .expect("unix sqlite path should parse");
        assert_eq!(
            unix.sqlite_path.as_deref(),
            Some(std::path::Path::new("/var/data/app.sqlite"))
        );

        let win_uri = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Sqlite,
            url: Some("jdbc:sqlite:file:/C:/Users/demo/my%20app.db?mode=ro"),
            host: None,
            port: None,
            database: None,
            properties: &empty,
            provider_properties: &empty,
            credentials: None,
        })
        .expect("win uri sqlite path should parse");
        assert_eq!(
            win_uri.sqlite_path.as_deref(),
            Some(std::path::Path::new("C:/Users/demo/my app.db"))
        );

        let mem = parse_connection_target(RawConnectionInput {
            kind: TargetKind::Sqlite,
            url: Some("jdbc:sqlite::memory:"),
            host: None,
            port: None,
            database: None,
            properties: &empty,
            provider_properties: &empty,
            credentials: None,
        });
        assert!(mem.is_err());
    }
}
