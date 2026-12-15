use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use thiserror::Error;

use crate::config::AppConfig;
use crate::dbeaver::crypto::{Credentials, decrypt_credentials_file};
use crate::dbeaver::url::{ParsedTarget, RawConnectionInput, TargetKind, parse_connection_target};
use crate::redact::Redactor;

const DBEAVER_DIR: &str = ".dbeaver";
const METADATA_DIR: &str = ".metadata";
const GENERAL_PROJECT: &str = "General";
const MAIN_DATA_SOURCES: &str = "data-sources.json";
const EXTRA_DATA_SOURCES_PREFIX: &str = "data-sources-";
const CREDENTIALS_FILE: &str = "credentials-config.json";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbType {
    Postgresql,
    Mysql,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UnavailableReason {
    CredentialsNotSaved,
    UnsupportedDatabase,
    SshNotSupported,
    InvalidConfiguration,
}

/// Public MCP response item for `list_available_connections`.
///
/// PRIVACY BY CONSTRUCTION:
/// This struct intentionally omits URL, host, port, database name, driver properties,
/// usernames, passwords, SSH details, and local file paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionListing {
    pub connection_name: String,
    pub project: String,
    pub name: String,
    pub db_type: DbType,
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub unavailable_reason: Option<UnavailableReason>,
}

#[derive(Debug, Clone)]
pub enum ConnectionAvailability {
    Available(ParsedTarget),
    Unavailable(UnavailableReason),
}

/// Internal resolved connection (kept strictly inside the server process).
#[derive(Clone)]
pub struct ResolvedConnection {
    pub display_name: String,
    pub project: String,
    pub id: String,
    pub name: String,
    pub db_type: DbType,
    pub availability: ConnectionAvailability,
    pub redactor: Redactor,
}

impl ResolvedConnection {
    pub fn to_listing(&self) -> ConnectionListing {
        match &self.availability {
            ConnectionAvailability::Available(_) => ConnectionListing {
                connection_name: self.display_name.clone(),
                project: self.project.clone(),
                name: self.name.clone(),
                db_type: self.db_type,
                available: true,
                unavailable_reason: None,
            },
            ConnectionAvailability::Unavailable(reason) => ConnectionListing {
                connection_name: self.display_name.clone(),
                project: self.project.clone(),
                name: self.name.clone(),
                db_type: self.db_type,
                available: false,
                unavailable_reason: Some(*reason),
            },
        }
    }
}

#[derive(Debug, Error)]
pub enum CatalogError {
    #[error("{0}")]
    NotFound(String),
    #[error("{0}")]
    Ambiguous(String),
}

// --- Raw DBeaver JSON schema ---

#[derive(Debug, Deserialize)]
struct RawDataSources {
    #[serde(default)]
    connections: BTreeMap<String, RawConnection>,
}

#[derive(Debug, Deserialize)]
struct RawConnection {
    #[serde(default)]
    provider: Option<String>,
    #[serde(default)]
    driver: Option<String>,
    #[serde(default)]
    name: Option<String>,
    #[serde(default, rename = "save-password")]
    save_password: bool,
    #[serde(default)]
    configuration: Option<RawConfiguration>,
}

#[derive(Debug, Default, Deserialize)]
struct RawConfiguration {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    host: Option<String>,
    #[serde(default)]
    port: Option<Value>,
    #[serde(default)]
    database: Option<String>,
    #[serde(default)]
    properties: HashMap<String, Value>,
    #[serde(default)]
    handlers: HashMap<String, Value>,
}

struct RawCatalogEntry {
    project: String,
    id: String,
    name: String,
    provider: String,
    driver: String,
    save_password: bool,
    url: Option<String>,
    host: Option<String>,
    port: Option<String>,
    database: Option<String>,
    properties: HashMap<String, String>,
    ssh_enabled: bool,
    credentials: Option<Credentials>,
}

/// Load and resolve all permitted DBeaver connections from the configured workspace.
pub fn load_connections(config: &AppConfig) -> Vec<ResolvedConnection> {
    let raw_entries = read_workspace_entries(&config.workspace_dir);
    let display_names = compute_display_names(&raw_entries);

    let mut resolved = Vec::with_capacity(raw_entries.len());
    for (entry, display_name) in raw_entries.into_iter().zip(display_names.into_iter()) {
        if !config.is_connection_permitted(&display_name, &entry.project, &entry.name) {
            continue;
        }
        resolved.push(resolve_entry(entry, display_name, &config.workspace_dir));
    }
    resolved
}

/// Resolve a user-requested connection name using the same disambiguation rules as `dbeaver-mcp`.
/// Error messages NEVER contain URLs, hosts, or credentials—only safe display names.
pub fn resolve_connection_by_name(
    requested: &str,
    connections: &[ResolvedConnection],
) -> Result<ResolvedConnection, CatalogError> {
    let by_display: Vec<&ResolvedConnection> = connections
        .iter()
        .filter(|c| c.display_name == requested)
        .collect();
    if by_display.len() == 1 {
        return Ok(by_display[0].clone());
    }

    let by_qualified: Vec<&ResolvedConnection> = connections
        .iter()
        .filter(|c| format!("{}/{}", c.project, c.name) == requested)
        .collect();

    let candidates = if !by_qualified.is_empty() {
        by_qualified
    } else {
        connections
            .iter()
            .filter(|c| c.name == requested)
            .collect()
    };

    if candidates.len() == 1 {
        return Ok(candidates[0].clone());
    }
    if candidates.len() > 1 {
        let names: Vec<&str> = candidates.iter().map(|c| c.display_name.as_str()).collect();
        return Err(CatalogError::Ambiguous(format!(
            "Connection name '{}' is ambiguous; use one of: {}",
            requested,
            names.join(", ")
        )));
    }

    if connections.is_empty() {
        return Err(CatalogError::NotFound(format!(
            "Connection '{}' not found: there are no connections available",
            requested
        )));
    }
    let available: Vec<&str> = connections.iter().map(|c| c.display_name.as_str()).collect();
    Err(CatalogError::NotFound(format!(
        "Connection '{}' not found; available connections: {}",
        requested,
        available.join(", ")
    )))
}

fn read_workspace_entries(workspace_dir: &Path) -> Vec<RawCatalogEntry> {
    if !workspace_dir.is_dir() {
        return Vec::new();
    }

    let mut project_dirs: Vec<(String, PathBuf)> = match std::fs::read_dir(workspace_dir) {
        Ok(read_dir) => read_dir
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                name != METADATA_DIR && p.join(DBEAVER_DIR).is_dir()
            })
            .filter_map(|p| {
                let name = p.file_name()?.to_str()?.to_string();
                Some((name, p))
            })
            .collect(),
        Err(_) => return Vec::new(),
    };

    // Match DBeaverWorkspaceImpl ordering: "General" first, then case-insensitive ascending.
    project_dirs.sort_by(|(a, _), (b, _)| {
        let a_not_gen = a != GENERAL_PROJECT;
        let b_not_gen = b != GENERAL_PROJECT;
        a_not_gen
            .cmp(&b_not_gen)
            .then_with(|| a.to_ascii_lowercase().cmp(&b.to_ascii_lowercase()))
            .then_with(|| a.cmp(b))
    });

    let mut entries = Vec::new();
    for (project_name, project_path) in project_dirs {
        let dbeaver_dir = project_path.join(DBEAVER_DIR);
        let secrets = read_project_secrets(&dbeaver_dir);
        for ds_file in list_data_sources_files(&dbeaver_dir) {
            let Ok(content) = std::fs::read_to_string(&ds_file) else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<RawDataSources>(&content) else {
                continue;
            };
            for (id, conn) in parsed.connections {
                let cfg = conn.configuration.unwrap_or_default();
                let port = cfg.port.as_ref().and_then(json_value_to_string);
                let properties: HashMap<String, String> = cfg
                    .properties
                    .iter()
                    .filter_map(|(k, v)| Some((k.clone(), json_value_to_string(v)?)))
                    .collect();
                let ssh_enabled = cfg
                    .handlers
                    .get("ssh_tunnel")
                    .and_then(|h| h.get("enabled"))
                    .and_then(Value::as_bool)
                    .unwrap_or(false);

                let credentials = if conn.save_password {
                    Some(secrets.get(&id).cloned().unwrap_or_default())
                } else {
                    None
                };

                entries.push(RawCatalogEntry {
                    project: project_name.clone(),
                    name: conn.name.unwrap_or_else(|| id.clone()),
                    id,
                    provider: conn.provider.unwrap_or_default(),
                    driver: conn.driver.unwrap_or_default(),
                    save_password: conn.save_password,
                    url: cfg.url,
                    host: cfg.host,
                    port,
                    database: cfg.database,
                    properties,
                    ssh_enabled,
                    credentials,
                });
            }
        }
    }

    entries
}

fn read_project_secrets(dbeaver_dir: &Path) -> HashMap<String, Credentials> {
    let cred_path = dbeaver_dir.join(CREDENTIALS_FILE);
    if !cred_path.is_file() {
        return HashMap::new();
    }
    decrypt_credentials_file(&cred_path).unwrap_or_default()
}

fn list_data_sources_files(dbeaver_dir: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    let main_file = dbeaver_dir.join(MAIN_DATA_SOURCES);
    if main_file.is_file() {
        files.push(main_file);
    }

    let mut extras: Vec<PathBuf> = match std::fs::read_dir(dbeaver_dir) {
        Ok(rd) => rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| {
                if !p.is_file() {
                    return false;
                }
                let name = p
                    .file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or_default();
                name.starts_with(EXTRA_DATA_SOURCES_PREFIX) && name.ends_with(".json")
            })
            .collect(),
        Err(_) => Vec::new(),
    };
    extras.sort();
    files.extend(extras);
    files
}

fn json_value_to_string(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn compute_display_names(entries: &[RawCatalogEntry]) -> Vec<String> {
    entries
        .iter()
        .enumerate()
        .map(|(i, entry)| {
            let qualified = format!("{}/{}", entry.project, entry.name);
            let is_unique_name = entries.iter().enumerate().all(|(j, other)| {
                if i == j {
                    return true;
                }
                let other_q = format!("{}/{}", other.project, other.name);
                other.name != entry.name && other_q != entry.name
            });
            if is_unique_name {
                return entry.name.clone();
            }

            let is_unique_qualified = entries.iter().enumerate().all(|(j, other)| {
                if i == j {
                    return true;
                }
                format!("{}/{}", other.project, other.name) != qualified
            });
            if is_unique_qualified {
                qualified
            } else {
                format!("{qualified} [{}]", entry.id)
            }
        })
        .collect()
}

fn classify_db_type(entry: &RawCatalogEntry) -> DbType {
    let provider = entry.provider.to_ascii_lowercase();
    let driver = entry.driver.to_ascii_lowercase();
    let url = entry
        .url
        .as_deref()
        .unwrap_or_default()
        .to_ascii_lowercase();

    if provider == "postgresql"
        || provider == "postgres"
        || driver.contains("postgres")
        || url.starts_with("jdbc:postgresql:")
        || url.starts_with("postgresql://")
        || url.starts_with("postgres://")
    {
        return DbType::Postgresql;
    }

    if provider == "mysql"
        || provider == "mariadb"
        || driver.starts_with("mysql")
        || driver.starts_with("maria")
        || url.starts_with("jdbc:mysql:")
        || url.starts_with("jdbc:mariadb:")
        || url.starts_with("mysql://")
    {
        return DbType::Mysql;
    }

    DbType::Unsupported
}

fn resolve_entry(
    entry: RawCatalogEntry,
    display_name: String,
    workspace_dir: &Path,
) -> ResolvedConnection {
    let db_type = classify_db_type(&entry);

    // Build per-connection redactor immediately with every sensitive piece of metadata.
    let mut redactor = Redactor::new();
    redactor.add_secret(workspace_dir.to_string_lossy());
    if let Some(raw_url) = &entry.url {
        redactor.add_secret(raw_url);
    }
    if let Some(host) = &entry.host {
        redactor.add_identifier(host);
    }
    if let Some(creds) = &entry.credentials {
        redactor.add_secret(&creds.password);
        redactor.add_identifier(&creds.user);
    }
    for (k, v) in &entry.properties {
        let kl = k.to_ascii_lowercase();
        if kl.contains("pass") || kl.contains("secret") || kl.contains("token") {
            redactor.add_secret(v);
        }
    }

    if entry.ssh_enabled {
        return ResolvedConnection {
            display_name,
            project: entry.project,
            id: entry.id,
            name: entry.name,
            db_type,
            availability: ConnectionAvailability::Unavailable(UnavailableReason::SshNotSupported),
            redactor,
        };
    }

    let target_kind = match db_type {
        DbType::Postgresql => TargetKind::Postgresql,
        DbType::Mysql => TargetKind::Mysql,
        DbType::Unsupported => {
            return ResolvedConnection {
                display_name,
                project: entry.project,
                id: entry.id,
                name: entry.name,
                db_type,
                availability: ConnectionAvailability::Unavailable(
                    UnavailableReason::UnsupportedDatabase,
                ),
                redactor,
            };
        }
    };

    let parsed = match parse_connection_target(RawConnectionInput {
        kind: target_kind,
        url: entry.url.as_deref(),
        host: entry.host.as_deref(),
        port: entry.port.as_deref(),
        database: entry.database.as_deref(),
        properties: &entry.properties,
        credentials: entry.credentials.as_ref(),
    }) {
        Ok(t) => t,
        Err(_) => {
            return ResolvedConnection {
                display_name,
                project: entry.project,
                id: entry.id,
                name: entry.name,
                db_type,
                availability: ConnectionAvailability::Unavailable(
                    UnavailableReason::InvalidConfiguration,
                ),
                redactor,
            };
        }
    };

    // Register all parsed host/credential secrets into the redactor too!
    redactor.add_identifier(&parsed.host);
    redactor.add_identifier(&parsed.username);
    redactor.add_secret(&parsed.password);
    for secret in &parsed.url_embedded_secrets {
        redactor.add_secret(secret);
    }

    // If save-password is false AND URL didn't provide credentials, mark CREDENTIALS_NOT_SAVED.
    if !entry.save_password && parsed.username.is_empty() && parsed.password.is_empty() {
        return ResolvedConnection {
            display_name,
            project: entry.project,
            id: entry.id,
            name: entry.name,
            db_type,
            availability: ConnectionAvailability::Unavailable(
                UnavailableReason::CredentialsNotSaved,
            ),
            redactor,
        };
    }

    ResolvedConnection {
        display_name,
        project: entry.project,
        id: entry.id,
        name: entry.name,
        db_type,
        availability: ConnectionAvailability::Available(parsed),
        redactor,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dbeaver::crypto::encrypt_credentials_bytes;
    use tempfile::TempDir;

    fn setup_fake_workspace() -> TempDir {
        let dir = TempDir::new().unwrap();

        // General project with MySQL (password in JDBC URL!), Postgres (saved cred), SSH conn, Oracle conn
        let gen_dbeaver = dir.path().join("General").join(".dbeaver");
        std::fs::create_dir_all(&gen_dbeaver).unwrap();

        let ds_json = r#"{
            "connections": {
                "mysql-1": {
                    "provider": "mysql",
                    "driver": "mysql8",
                    "name": "orders-dev",
                    "save-password": true,
                    "configuration": {
                        "url": "jdbc:mysql://secret-rds.internal.cn:3306/orders?user=ro_user&password=TOP_SECRET_URL_PASS&useSSL=false",
                        "host": "secret-rds.internal.cn",
                        "port": "3306",
                        "database": "orders"
                    }
                },
                "pg-1": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "analytics",
                    "save-password": true,
                    "configuration": {
                        "url": "jdbc:postgresql://pg-secret.internal:5432/analytics?sslmode=require",
                        "host": "pg-secret.internal",
                        "port": "5432",
                        "database": "analytics"
                    }
                },
                "ssh-1": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "bastion-db",
                    "save-password": true,
                    "configuration": {
                        "url": "jdbc:postgresql://10.0.0.5:5432/prod",
                        "handlers": {
                            "ssh_tunnel": {
                                "enabled": true,
                                "properties": { "host": "jump.secret.internal" }
                            }
                        }
                    }
                },
                "ora-1": {
                    "provider": "oracle",
                    "driver": "oracle_thin",
                    "name": "legacy-ora",
                    "save-password": true,
                    "configuration": {
                        "url": "jdbc:oracle:thin:@ora.secret:1521:ORCL"
                    }
                }
            }
        }"#;
        std::fs::write(gen_dbeaver.join("data-sources.json"), ds_json).unwrap();

        let cred_json = r##"{
            "pg-1": {
                "#connection": {
                    "user": "pg_ro",
                    "password": "PG_VAULT_PASSWORD_999"
                }
            },
            "mysql-1": {
                "#connection": {
                    "user": "ro_user",
                    "password": ""
                }
            }
        }"##;
        std::fs::write(
            gen_dbeaver.join("credentials-config.json"),
            encrypt_credentials_bytes(cred_json),
        )
        .unwrap();

        // Second project with duplicate connection name "analytics"
        let billing_dbeaver = dir.path().join("Billing").join(".dbeaver");
        std::fs::create_dir_all(&billing_dbeaver).unwrap();
        let billing_ds = r#"{
            "connections": {
                "pg-2": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "analytics",
                    "save-password": false,
                    "configuration": {
                        "host": "billing-pg.secret",
                        "port": "5432",
                        "database": "billing"
                    }
                }
            }
        }"#;
        std::fs::write(billing_dbeaver.join("data-sources.json"), billing_ds).unwrap();

        dir
    }

    #[test]
    fn listings_never_expose_urls_hosts_or_passwords() {
        let ws = setup_fake_workspace();
        let mut cfg = AppConfig::default();
        cfg.workspace_dir = ws.path().to_path_buf();

        let conns = load_connections(&cfg);
        assert_eq!(conns.len(), 5);

        let listings: Vec<ConnectionListing> = conns.iter().map(ResolvedConnection::to_listing).collect();
        let serialized = serde_json::to_string_pretty(&listings).unwrap();

        // CRITICAL PRIVACY ASSERTIONS: zero sensitive data anywhere in serialized listings!
        for forbidden in [
            "jdbc:",
            "secret-rds.internal.cn",
            "TOP_SECRET_URL_PASS",
            "pg-secret.internal",
            "PG_VAULT_PASSWORD_999",
            "pg_ro",
            "ro_user",
            "10.0.0.5",
            "jump.secret.internal",
            "ora.secret",
            "billing-pg.secret",
            "url",
            "password",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "Leaked sensitive token '{forbidden}' in listing JSON:\n{serialized}"
            );
        }

        // Verify project disambiguation & availability statuses
        let mysql = listings.iter().find(|c| c.connection_name == "orders-dev").unwrap();
        assert_eq!(mysql.project, "General");
        assert_eq!(mysql.db_type, DbType::Mysql);
        assert!(mysql.available);

        let gen_pg = listings.iter().find(|c| c.connection_name == "General/analytics").unwrap();
        assert!(gen_pg.available);

        let bill_pg = listings.iter().find(|c| c.connection_name == "Billing/analytics").unwrap();
        assert!(!bill_pg.available);
        assert_eq!(bill_pg.unavailable_reason, Some(UnavailableReason::CredentialsNotSaved));

        let ssh = listings.iter().find(|c| c.connection_name == "bastion-db").unwrap();
        assert!(!ssh.available);
        assert_eq!(ssh.unavailable_reason, Some(UnavailableReason::SshNotSupported));

        let ora = listings.iter().find(|c| c.connection_name == "legacy-ora").unwrap();
        assert!(!ora.available);
        assert_eq!(ora.unavailable_reason, Some(UnavailableReason::UnsupportedDatabase));

        // Verify mysql target actually resolved the URL-embedded password internally, and redactor scrubs it
        let mysql_resolved = resolve_connection_by_name("orders-dev", &conns).unwrap();
        match &mysql_resolved.availability {
            ConnectionAvailability::Available(target) => {
                assert_eq!(target.password, "TOP_SECRET_URL_PASS");
                assert_eq!(target.host, "secret-rds.internal.cn");
            }
            _ => panic!("expected available"),
        }
        let scrubbed = mysql_resolved.redactor.scrub("Error connecting to secret-rds.internal.cn with TOP_SECRET_URL_PASS");
        assert!(!scrubbed.contains("secret-rds.internal.cn"));
        assert!(!scrubbed.contains("TOP_SECRET_URL_PASS"));
    }
}
