use std::sync::OnceLock;

use percent_encoding::{NON_ALPHANUMERIC, utf8_percent_encode};
use regex::Regex;

/// Scrubs URLs, credentials, hostnames, and sensitive substrings from any error text
/// before it can ever be returned to an MCP client / LLM.
#[derive(Clone, Default)]
pub struct Redactor {
    /// Exact literal strings to mask (sorted longest-first at scrub time).
    literals: Vec<String>,
}

impl Redactor {
    pub fn new() -> Self {
        Self::default()
    }

    /// Register a secret string (password, raw URL, etc.) to always scrub.
    pub fn add_secret(&mut self, value: impl AsRef<str>) {
        let s = value.as_ref().trim();
        if s.is_empty() {
            return;
        }
        self.push_unique(s.to_string());

        // Also register percent-encoded variant in case a driver echoes URL-encoded secrets.
        let encoded = utf8_percent_encode(s, NON_ALPHANUMERIC).to_string();
        if encoded != s && !encoded.is_empty() {
            self.push_unique(encoded);
        }
    }

    /// Register an endpoint/host or username (only scrubs non-trivial lengths to avoid corrupting generic text).
    pub fn add_identifier(&mut self, value: impl AsRef<str>) {
        let s = value.as_ref().trim();
        if s.len() >= 3 {
            self.push_unique(s.to_string());
        }
    }

    fn push_unique(&mut self, value: String) {
        if !self.literals.iter().any(|existing| existing == &value) {
            self.literals.push(value);
        }
    }

    /// Scrub all registered literals and generic credential/URL patterns from `input`.
    pub fn scrub(&self, input: &str) -> String {
        let mut out = input.to_string();

        // 1. Replace exact literals longest-first so full URLs/passwords are masked completely.
        let mut sorted: Vec<&String> = self.literals.iter().collect();
        sorted.sort_by(|a, b| b.len().cmp(&a.len()));
        for lit in sorted {
            if !lit.is_empty() && out.contains(lit.as_str()) {
                out = out.replace(lit.as_str(), "[REDACTED]");
            }
        }

        // 2. Apply generic regex scrubbers for any driver-formatted URLs, credentials, or paths.
        out = jdbc_url_regex()
            .replace_all(&out, "[REDACTED_URL]")
            .into_owned();
        out = native_url_regex()
            .replace_all(&out, "[REDACTED_URL]")
            .into_owned();
        out = kv_secret_regex()
            .replace_all(&out, "$1=[REDACTED]")
            .into_owned();
        out = mysql_user_host_regex()
            .replace_all(&out, "for user '[REDACTED]'@'[REDACTED]'")
            .into_owned();
        out = pg_user_regex()
            .replace_all(&out, "for user \"[REDACTED]\"")
            .into_owned();
        out = mssql_user_regex()
            .replace_all(&out, "for user '[REDACTED]'")
            .into_owned();
        out = dbeaver_path_regex()
            .replace_all(&out, "[REDACTED_PATH]")
            .into_owned();
        out = ssh_key_path_regex()
            .replace_all(&out, "[REDACTED_PATH]")
            .into_owned();
        out = ipv4_port_regex()
            .replace_all(&out, "[REDACTED_ADDR]")
            .into_owned();

        out
    }
}

fn jdbc_url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)jdbc:[a-z0-9+._-]+:[^\s"'<>)]+"#).unwrap())
}

fn native_url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:postgres(?:ql)?|mysql|mariadb|oracle|sqlite|sqlserver|mssql|clickhouse|dm|kingbase\d*|oceanbase|db2|firebird(?:sql)?|snowflake|duckdb|trino|presto|hive2?)://[^\s"'<>)]+"#,
        )
        .unwrap()
    })
}

fn kv_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)\b(password|passwd|pwd|secret|token|apikey|api_key)\s*[:=]\s*[^\s&;,'")]+"#)
            .unwrap()
    })
}

fn mysql_user_host_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)for user '[^']*'@'[^']*'"#).unwrap())
}

fn pg_user_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)for user "[^"]*""#).unwrap())
}

fn mssql_user_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r#"(?i)for user '[^']*'"#).unwrap())
}

fn dbeaver_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:[a-z]:\\|/)[^\s"'<>]*?(?:DBeaverData|\.dbeaver)[^\s"'<>]*"#).unwrap()
    })
}

fn ssh_key_path_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r#"(?i)(?:[a-z]:\\|/)[^\s"'<>]*?(?:\.ssh|\.pem|\.ppk|id_rsa|id_ed25519|id_ecdsa)[^\s"'<>]*"#)
            .unwrap()
    })
}

fn ipv4_port_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b\d{1,3}(?:\.\d{1,3}){3}(?::\d{1,5})?\b").unwrap())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scrubs_urls_passwords_hosts_and_driver_auth_messages() {
        let mut r = Redactor::new();
        r.add_secret("jdbc:mysql://rds.prod.internal:3306/pay?user=pay_user&password=My#SuperSecret!");
        r.add_secret("My#SuperSecret!");
        r.add_identifier("rds.prod.internal");
        r.add_identifier("pay_user");

        let msg1 = "Failed to connect to jdbc:mysql://rds.prod.internal:3306/pay?user=pay_user&password=My#SuperSecret!";
        let s1 = r.scrub(msg1);
        assert!(!s1.contains("rds.prod.internal"));
        assert!(!s1.contains("My#SuperSecret!"));
        assert!(!s1.contains("pay_user"));

        let msg2 = "Access denied for user 'admin'@'10.20.30.40' (using password: YES)";
        let s2 = r.scrub(msg2);
        assert!(!s2.contains("admin"));
        assert!(!s2.contains("10.20.30.40"));

        let msg3 = r#"password authentication failed for user "neondb_owner" at 192.168.1.50:5432"#;
        let s3 = r.scrub(msg3);
        assert!(!s3.contains("neondb_owner"));
        assert!(!s3.contains("192.168.1.50"));

        let msg4 = r#"Could not read C:\Users\Alice\AppData\Roaming\DBeaverData\workspace6\General\.dbeaver\credentials-config.json"#;
        let s4 = r.scrub(msg4);
        assert!(!s4.contains("Alice"));
        assert!(!s4.contains("credentials-config.json"));
    }
}
