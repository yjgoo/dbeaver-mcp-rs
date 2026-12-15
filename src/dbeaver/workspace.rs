use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use thiserror::Error;

use crate::config::AppConfig;
use crate::dbeaver::crypto::{
    ConnectionSecrets, Credentials, SshTunnelSecrets, decrypt_credentials_file,
};
use crate::dbeaver::drivers::{
    DriverCatalog, JdbcTarget, build_jdbc_url, extract_embedded_jdbc_secrets,
    extract_host_port_from_jdbc_url, is_embedded_jdbc_url,
};
use crate::dbeaver::url::{ParsedTarget, RawConnectionInput, TargetKind, parse_connection_target};
use crate::redact::Redactor;
use crate::ssh::{
    SshAuth, SshHop, SshSettings, is_key_content_encrypted, is_key_file_encrypted,
};

const DBEAVER_DIR: &str = ".dbeaver";
const METADATA_DIR: &str = ".metadata";
const GENERAL_PROJECT: &str = "General";
const MAIN_DATA_SOURCES: &str = "data-sources.json";
const EXTRA_DATA_SOURCES_PREFIX: &str = "data-sources-";
const CREDENTIALS_FILE: &str = "credentials-config.json";
const DEFAULT_SSH_PORT: u16 = 22;
const DBEAVER_DEFAULT_JUMP_COUNT: usize = 5;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum DbType {
    Postgresql,
    Mysql,
    Oracle,
    SqlServer,
    Sqlite,
    Jdbc,
    Unsupported,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UnavailableReason {
    CredentialsNotSaved,
    UnsupportedDatabase,
    DriverNotFound,
    JavaNotFound,
    SshCredentialsNotSaved,
    SshKeyNotFound,
    SshAgentNotFound,
    InvalidConfiguration,
}

/// Public MCP response item for `list_available_connections`.
///
/// PRIVACY BY CONSTRUCTION:
/// This struct intentionally omits URL, host, port, database name, driver properties,
/// usernames, passwords, SSH hosts/hops/keys, and local file paths.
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
pub enum ExecutionBackend {
    Native(ParsedTarget),
    Jdbc(JdbcTarget),
}

#[derive(Debug, Clone)]
pub struct AvailableRoute {
    pub backend: ExecutionBackend,
    pub ssh: Option<SshSettings>,
}

#[derive(Debug, Clone)]
pub enum ConnectionAvailability {
    Available(AvailableRoute),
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
    #[serde(default, rename = "provider-properties")]
    provider_properties: HashMap<String, Value>,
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
    provider_properties: HashMap<String, String>,
    credentials: Option<Credentials>,
    ssh: Option<SshSettings>,
}

/// Load and resolve all permitted DBeaver connections (assuming no SSH agent unless probed).
pub fn load_connections(config: &AppConfig) -> Vec<ResolvedConnection> {
    load_connections_with_agent(config, false)
}

/// Load and resolve all permitted DBeaver connections with explicit SSH agent availability.
pub fn load_connections_with_agent(
    config: &AppConfig,
    agent_available: bool,
) -> Vec<ResolvedConnection> {
    let raw_entries = read_workspace_entries(&config.workspace_dir);
    let display_names = compute_display_names(&raw_entries);
    let driver_catalog = if config.jdbc_bridge_enabled {
        Some(DriverCatalog::load(config))
    } else {
        None
    };

    let mut resolved = Vec::with_capacity(raw_entries.len());
    for (entry, display_name) in raw_entries.into_iter().zip(display_names.into_iter()) {
        if !config.is_connection_permitted(&display_name, &entry.project, &entry.name) {
            continue;
        }
        resolved.push(resolve_entry(
            entry,
            display_name,
            config,
            driver_catalog.as_ref(),
            agent_available,
        ));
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
                let provider_properties: HashMap<String, String> = cfg
                    .provider_properties
                    .iter()
                    .filter_map(|(k, v)| Some((k.clone(), json_value_to_string(v)?)))
                    .collect();

                let conn_secrets = secrets.get(&id);
                let credentials = if conn.save_password {
                    Some(
                        conn_secrets
                            .and_then(|s| s.connection.clone())
                            .unwrap_or_default(),
                    )
                } else {
                    None
                };

                let ssh = parse_ssh_handler(
                    cfg.handlers.get("ssh_tunnel"),
                    conn_secrets.and_then(|s| s.ssh_tunnel.as_ref()),
                );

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
                    provider_properties,
                    credentials,
                    ssh,
                });
            }
        }
    }

    entries
}

fn parse_ssh_handler(
    handler_val: Option<&Value>,
    secrets: Option<&SshTunnelSecrets>,
) -> Option<SshSettings> {
    let handler = handler_val?.as_object()?;
    let enabled = handler
        .get("enabled")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !enabled {
        return None;
    }

    let props = handler.get("properties").and_then(Value::as_object)?;
    let save_password = handler
        .get("save-password")
        .or_else(|| handler.get("savePassword"))
        .and_then(Value::as_bool)
        .unwrap_or(false);

    // DBeaver saves the SSH username in credentials-config.json even when save-password is false.
    let main_user = secrets
        .and_then(|s| s.user.clone())
        .filter(|u| !u.is_empty())
        .or_else(|| prop_str(props, "user"))
        .unwrap_or_default();

    let saved_final_secret = if save_password {
        secrets.and_then(|s| s.password.clone())
    } else {
        None
    };

    let mut hops = Vec::new();

    // Parse optional jump servers in ascending numeric order: jumpServer0, jumpServer1, ...
    let declared_count = props
        .get("jumpServer.count")
        .and_then(json_value_to_usize)
        .unwrap_or(DBEAVER_DEFAULT_JUMP_COUNT);

    let mut jump_by_idx: BTreeMap<usize, HashMap<String, String>> = BTreeMap::new();
    for (k, v) in props {
        if let Some((idx, field)) = parse_jump_prop_key(k) {
            if let Some(val_str) = json_value_to_string(v) {
                jump_by_idx
                    .entry(idx)
                    .or_default()
                    .insert(field.to_string(), val_str);
            }
        }
    }

    for (idx, jmap) in jump_by_idx {
        if idx >= declared_count {
            continue;
        }
        let jump_enabled = jmap
            .get("enabled")
            .map(|v| v.eq_ignore_ascii_case("true"))
            .unwrap_or(false);
        if !jump_enabled {
            continue;
        }
        let Some(host) = jmap
            .get("host")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let port = jmap
            .get("port")
            .and_then(|p| p.trim().parse::<u16>().ok())
            .filter(|&p| p > 0)
            .unwrap_or(DEFAULT_SSH_PORT);
        let user = jmap
            .get("name")
            .or_else(|| jmap.get("user"))
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned)
            .unwrap_or_else(|| main_user.clone());
        let auth_type = jmap.get("authType").map(String::as_str);
        let key_path = jmap.get("keyPath").map(String::as_str);
        let jump_secret = if save_password {
            secrets.and_then(|s| s.jump_passwords.get(&idx).cloned())
        } else {
            None
        };

        hops.push(SshHop {
            host: host.to_string(),
            port,
            user,
            auth: build_ssh_auth(auth_type, key_path, None, jump_secret),
        });
    }

    // Final bastion server
    let host = prop_str(props, "host").unwrap_or_default();
    let port = props
        .get("port")
        .and_then(json_value_to_u16)
        .filter(|&p| p > 0)
        .unwrap_or(DEFAULT_SSH_PORT);
    let auth_type = prop_str(props, "authType");
    let key_path = prop_str(props, "keyPath");
    let key_value = secrets
        .and_then(|s| s.key_value.clone())
        .filter(|s| !s.trim().is_empty())
        .or_else(|| prop_str(props, "keyValue"));

    hops.push(SshHop {
        host,
        port,
        user: main_user,
        auth: build_ssh_auth(
            auth_type.as_deref(),
            key_path.as_deref(),
            key_value,
            saved_final_secret,
        ),
    });

    let remote_host = prop_str(props, "remoteHost").filter(|s| !s.is_empty());
    let remote_port = props
        .get("remotePort")
        .and_then(json_value_to_u16)
        .filter(|&p| p > 0);

    Some(SshSettings {
        hops,
        remote_host,
        remote_port,
    })
}

fn build_ssh_auth(
    auth_type: Option<&str>,
    key_path: Option<&str>,
    key_value: Option<String>,
    secret: Option<String>,
) -> SshAuth {
    let kind = auth_type
        .map(str::trim)
        .unwrap_or("PASSWORD")
        .to_ascii_uppercase();
    match kind.as_str() {
        "PUBLIC_KEY" => {
            let path = key_path
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(PathBuf::from);
            SshAuth::PublicKey {
                key_path: path,
                key_value: key_value.filter(|s| !s.trim().is_empty()),
                passphrase: secret,
            }
        }
        "AGENT" => SshAuth::Agent,
        _ => SshAuth::Password(secret),
    }
}

fn parse_jump_prop_key(key: &str) -> Option<(usize, &str)> {
    let rest = key.strip_prefix("jumpServer")?;
    let (idx_part, field) = rest.split_once('.')?;
    let idx = idx_part.parse::<usize>().ok()?;
    Some((idx, field))
}

fn prop_str(props: &Map<String, Value>, key: &str) -> Option<String> {
    props
        .get(key)
        .and_then(json_value_to_string)
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
}

fn json_value_to_usize(v: &Value) -> Option<usize> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|u| usize::try_from(u).ok()),
        Value::String(s) => s.trim().parse::<usize>().ok(),
        _ => None,
    }
}

fn json_value_to_u16(v: &Value) -> Option<u16> {
    match v {
        Value::Number(n) => n.as_u64().and_then(|u| u16::try_from(u).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    }
}

fn read_project_secrets(dbeaver_dir: &Path) -> HashMap<String, ConnectionSecrets> {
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

fn classify_db_type(entry: &RawCatalogEntry, jdbc_bridge_enabled: bool) -> DbType {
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

    if provider == "oracle"
        || driver.starts_with("oracle")
        || url.starts_with("jdbc:oracle:")
    {
        return DbType::Oracle;
    }

    if provider == "sqlserver"
        || provider == "mssql"
        || driver.starts_with("mssql")
        || driver.starts_with("sqlserver")
        || driver.contains("jtds")
        || url.starts_with("jdbc:sqlserver:")
        || url.starts_with("jdbc:jtds:sqlserver:")
        || url.starts_with("sqlserver://")
        || url.starts_with("mssql://")
    {
        return DbType::SqlServer;
    }

    if provider == "sqlite"
        || driver.starts_with("sqlite")
        || url.starts_with("jdbc:sqlite:")
        || url.starts_with("sqlite:")
    {
        return DbType::Sqlite;
    }

    if jdbc_bridge_enabled {
        DbType::Jdbc
    } else {
        DbType::Unsupported
    }
}

fn check_ssh_readiness(ssh: &SshSettings, agent_available: bool) -> Option<UnavailableReason> {
    if ssh.hops.is_empty() {
        return Some(UnavailableReason::InvalidConfiguration);
    }

    for hop in &ssh.hops {
        if hop.host.trim().is_empty() {
            return Some(UnavailableReason::InvalidConfiguration);
        }
        match &hop.auth {
            SshAuth::Password(None) => return Some(UnavailableReason::SshCredentialsNotSaved),
            SshAuth::Password(Some(_)) => {}
            SshAuth::PublicKey {
                key_path,
                key_value,
                passphrase,
            } => {
                if let Some(inline) = key_value {
                    if passphrase.is_none() && is_key_content_encrypted(inline) {
                        return Some(UnavailableReason::SshCredentialsNotSaved);
                    }
                } else {
                    let Some(path) = key_path else {
                        return Some(UnavailableReason::SshKeyNotFound);
                    };
                    if !path.is_file() {
                        return Some(UnavailableReason::SshKeyNotFound);
                    }
                    if passphrase.is_none() && is_key_file_encrypted(path) {
                        return Some(UnavailableReason::SshCredentialsNotSaved);
                    }
                }
            }
            SshAuth::Agent => {
                if !agent_available {
                    return Some(UnavailableReason::SshAgentNotFound);
                }
            }
        }
    }

    None
}

fn register_ssh_secrets(redactor: &mut Redactor, ssh: &SshSettings) {
    if let Some(rh) = &ssh.remote_host {
        redactor.add_identifier(rh);
    }
    for hop in &ssh.hops {
        redactor.add_identifier(&hop.host);
        redactor.add_identifier(&hop.user);
        match &hop.auth {
            SshAuth::Password(Some(p)) => redactor.add_secret(p),
            SshAuth::PublicKey {
                key_path,
                key_value,
                passphrase,
            } => {
                if let Some(p) = key_path {
                    redactor.add_secret(p.to_string_lossy());
                }
                if let Some(v) = key_value {
                    redactor.add_secret(v);
                }
                if let Some(pass) = passphrase {
                    redactor.add_secret(pass);
                }
            }
            _ => {}
        }
    }
}

fn resolve_entry(
    entry: RawCatalogEntry,
    display_name: String,
    config: &AppConfig,
    driver_catalog: Option<&DriverCatalog>,
    agent_available: bool,
) -> ResolvedConnection {
    let db_type = classify_db_type(&entry, config.jdbc_bridge_enabled);

    // Build per-connection redactor immediately with every sensitive piece of metadata.
    let mut redactor = Redactor::new();
    redactor.add_secret(config.workspace_dir.to_string_lossy());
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
    if let Some(ssh) = &entry.ssh {
        register_ssh_secrets(&mut redactor, ssh);
    }

    // Check SSH readiness before DB resolution (matching original dbeaver-mcp order).
    if let Some(ssh) = &entry.ssh {
        if let Some(reason) = check_ssh_readiness(ssh, agent_available) {
            return ResolvedConnection {
                display_name,
                project: entry.project,
                id: entry.id,
                name: entry.name,
                db_type,
                availability: ConnectionAvailability::Unavailable(reason),
                redactor,
            };
        }
    }

    if db_type == DbType::Jdbc {
        return resolve_jdbc_entry(entry, display_name, driver_catalog, redactor);
    }

    let target_kind = match db_type {
        DbType::Postgresql => TargetKind::Postgresql,
        DbType::Mysql => TargetKind::Mysql,
        DbType::Oracle => TargetKind::Oracle,
        DbType::SqlServer => TargetKind::SqlServer,
        DbType::Sqlite => TargetKind::Sqlite,
        DbType::Jdbc => unreachable!(),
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
        provider_properties: &entry.provider_properties,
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

    redactor.add_identifier(&parsed.host);
    redactor.add_identifier(&parsed.username);
    redactor.add_secret(&parsed.password);
    if let Some(path) = &parsed.sqlite_path {
        redactor.add_secret(path.to_string_lossy());
        if let Some(parent) = path.parent() {
            let p_str = parent.to_string_lossy();
            if p_str.len() >= 3 {
                redactor.add_secret(p_str);
            }
        }
    }
    for secret in &parsed.url_embedded_secrets {
        redactor.add_secret(secret);
    }

    if db_type == DbType::Sqlite {
        let valid_file = parsed
            .sqlite_path
            .as_deref()
            .map(Path::is_file)
            .unwrap_or(false);
        if !valid_file {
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
    } else if !entry.save_password && parsed.username.is_empty() && parsed.password.is_empty() {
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
        availability: ConnectionAvailability::Available(AvailableRoute {
            backend: ExecutionBackend::Native(parsed),
            ssh: entry.ssh,
        }),
        redactor,
    }
}

fn resolve_jdbc_entry(
    entry: RawCatalogEntry,
    display_name: String,
    driver_catalog: Option<&DriverCatalog>,
    mut redactor: Redactor,
) -> ResolvedConnection {
    let Some(catalog) = driver_catalog else {
        return ResolvedConnection {
            display_name,
            project: entry.project,
            id: entry.id,
            name: entry.name,
            db_type: DbType::Unsupported,
            availability: ConnectionAvailability::Unavailable(
                UnavailableReason::UnsupportedDatabase,
            ),
            redactor,
        };
    };

    let resolved_drv = catalog.resolve_driver(&entry.provider, &entry.driver);
    for jar in &resolved_drv.jars {
        redactor.add_secret(jar.to_string_lossy());
    }
    if let Some(java) = &catalog.java_exe {
        redactor.add_secret(java.to_string_lossy());
    }

    let Some(jdbc_url) = build_jdbc_url(
        entry.url.as_deref(),
        resolved_drv.sample_url.as_deref(),
        entry.host.as_deref(),
        entry.port.as_deref(),
        resolved_drv.default_port,
        entry.database.as_deref(),
    ) else {
        return ResolvedConnection {
            display_name,
            project: entry.project,
            id: entry.id,
            name: entry.name,
            db_type: DbType::Jdbc,
            availability: ConnectionAvailability::Unavailable(
                UnavailableReason::InvalidConfiguration,
            ),
            redactor,
        };
    };

    redactor.add_secret(&jdbc_url);

    let (url_user, url_pass, embedded_secrets) = extract_embedded_jdbc_secrets(&jdbc_url);
    for s in &embedded_secrets {
        redactor.add_secret(s);
    }

    let saved_user = entry
        .credentials
        .as_ref()
        .map(|c| c.user.as_str())
        .filter(|s| !s.is_empty());
    let saved_pass = entry
        .credentials
        .as_ref()
        .map(|c| c.password.as_str())
        .filter(|s| !s.is_empty());

    let username = saved_user
        .map(ToOwned::to_owned)
        .or(url_user)
        .or_else(|| entry.properties.get("user").cloned())
        .unwrap_or_default();
    let password = saved_pass
        .map(ToOwned::to_owned)
        .or(url_pass)
        .or_else(|| entry.properties.get("password").cloned())
        .unwrap_or_default();

    redactor.add_identifier(&username);
    redactor.add_secret(&password);

    let (url_host, url_port) = extract_host_port_from_jdbc_url(&jdbc_url);
    let host = entry
        .host
        .clone()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .or(url_host);
    let port = entry
        .port
        .as_deref()
        .and_then(|s| s.trim().parse::<u16>().ok())
        .filter(|&p| p > 0)
        .or(url_port)
        .or(resolved_drv.default_port);

    if let Some(h) = &host {
        redactor.add_identifier(h);
    }

    let requires_credentials = resolved_drv
        .requires_credentials
        .unwrap_or_else(|| !is_embedded_jdbc_url(&jdbc_url));

    if requires_credentials && !entry.save_password && username.is_empty() && password.is_empty() {
        return ResolvedConnection {
            display_name,
            project: entry.project,
            id: entry.id,
            name: entry.name,
            db_type: DbType::Jdbc,
            availability: ConnectionAvailability::Unavailable(
                UnavailableReason::CredentialsNotSaved,
            ),
            redactor,
        };
    }

    if resolved_drv.jars.is_empty() {
        return ResolvedConnection {
            display_name,
            project: entry.project,
            id: entry.id,
            name: entry.name,
            db_type: DbType::Jdbc,
            availability: ConnectionAvailability::Unavailable(UnavailableReason::DriverNotFound),
            redactor,
        };
    }

    let Some(java_exe) = catalog.java_exe.clone() else {
        return ResolvedConnection {
            display_name,
            project: entry.project,
            id: entry.id,
            name: entry.name,
            db_type: DbType::Jdbc,
            availability: ConnectionAvailability::Unavailable(UnavailableReason::JavaNotFound),
            redactor,
        };
    };

    // Merge DBeaver connection properties + declarative dialect.json properties
    let mut props = entry.properties;
    for (k, v) in resolved_drv.extra_properties {
        props.entry(k).or_insert(v);
    }
    // Strip user/password from generic properties map because they are passed explicitly
    props.retain(|k, _| {
        !matches!(
            k.to_ascii_lowercase().as_str(),
            "user" | "username" | "password" | "pwd"
        )
    });

    ResolvedConnection {
        display_name,
        project: entry.project,
        id: entry.id,
        name: entry.name,
        db_type: DbType::Jdbc,
        availability: ConnectionAvailability::Available(AvailableRoute {
            backend: ExecutionBackend::Jdbc(JdbcTarget {
                provider: entry.provider,
                driver: entry.driver,
                jdbc_url,
                host,
                port,
                username,
                password,
                properties: props,
                driver_class: resolved_drv.driver_class,
                driver_jars: resolved_drv.jars,
                java_exe,
                extra_forbidden_functions: resolved_drv.extra_forbidden_functions,
                read_only_transaction_sql: resolved_drv.read_only_transaction_sql,
                url_embedded_secrets: embedded_secrets,
            }),
            ssh: entry.ssh,
        }),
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
                "ssh-ready": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "bastion-ready",
                    "save-password": true,
                    "configuration": {
                        "url": "jdbc:postgresql://10.0.0.5:5432/prod",
                        "handlers": {
                            "ssh_tunnel": {
                                "enabled": true,
                                "save-password": true,
                                "properties": {
                                    "host": "jump.secret.internal",
                                    "port": 2222,
                                    "authType": "PASSWORD",
                                    "jumpServer.count": 1,
                                    "jumpServer0.enabled": true,
                                    "jumpServer0.host": "hop0.secret.internal",
                                    "jumpServer0.port": 22,
                                    "jumpServer0.name": "hop0_user",
                                    "jumpServer0.authType": "PASSWORD"
                                }
                            }
                        }
                    }
                },
                "ssh-nosave": {
                    "provider": "postgresql",
                    "driver": "postgres-jdbc",
                    "name": "bastion-nosave",
                    "save-password": true,
                    "configuration": {
                        "url": "jdbc:postgresql://10.0.0.6:5432/prod",
                        "handlers": {
                            "ssh_tunnel": {
                                "enabled": true,
                                "save-password": false,
                                "properties": {
                                    "host": "jump2.secret.internal",
                                    "port": 22,
                                    "authType": "PASSWORD"
                                }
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
                },
                "fb-1": {
                    "provider": "firebird",
                    "driver": "jaybird",
                    "name": "legacy-fb",
                    "save-password": true,
                    "configuration": {
                        "url": "jdbc:firebirdsql://fb.secret:3050/db.fdb"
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
            },
            "ssh-ready": {
                "#connection": {
                    "user": "pg_prod_ro",
                    "password": "DB_PROD_PASSWORD"
                },
                "network/ssh_tunnel": {
                    "user": "bastion_user",
                    "password": "BASTION_SSH_PASSWORD",
                    "jumpServer0.password": "HOP0_SSH_PASSWORD"
                }
            },
            "ssh-nosave": {
                "#connection": {
                    "user": "pg_prod_ro",
                    "password": "DB_PROD_PASSWORD"
                },
                "network/ssh_tunnel": {
                    "user": "bastion_user"
                }
            }
        }"##;
        std::fs::write(
            gen_dbeaver.join("credentials-config.json"),
            encrypt_credentials_bytes(cred_json),
        )
        .unwrap();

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
    fn listings_never_expose_urls_hosts_passwords_or_ssh_details() {
        let ws = setup_fake_workspace();
        let mut cfg = AppConfig::default();
        cfg.workspace_dir = ws.path().to_path_buf();

        let conns = load_connections(&cfg);
        assert_eq!(conns.len(), 7);

        let listings: Vec<ConnectionListing> = conns
            .iter()
            .map(ResolvedConnection::to_listing)
            .collect();
        let serialized = serde_json::to_string_pretty(&listings).unwrap();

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
            "hop0.secret.internal",
            "hop0_user",
            "BASTION_SSH_PASSWORD",
            "HOP0_SSH_PASSWORD",
            "ora.secret",
            "fb.secret",
            "billing-pg.secret",
            "url",
            "password",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "Leaked sensitive token '{forbidden}' in listing JSON:\n{serialized}"
            );
        }

        let ssh_ready = listings
            .iter()
            .find(|c| c.connection_name == "bastion-ready")
            .unwrap();
        assert!(ssh_ready.available);

        let ssh_nosave = listings
            .iter()
            .find(|c| c.connection_name == "bastion-nosave")
            .unwrap();
        assert!(!ssh_nosave.available);
        assert_eq!(
            ssh_nosave.unavailable_reason,
            Some(UnavailableReason::SshCredentialsNotSaved)
        );

        let ora = listings
            .iter()
            .find(|c| c.connection_name == "legacy-ora")
            .unwrap();
        assert_eq!(ora.db_type, DbType::Oracle);
        assert!(ora.available);

        let fb = listings
            .iter()
            .find(|c| c.connection_name == "legacy-fb")
            .unwrap();
        assert_eq!(fb.db_type, DbType::Jdbc);
        assert!(!fb.available);
        assert_eq!(
            fb.unavailable_reason,
            Some(UnavailableReason::DriverNotFound)
        );

        // When JDBC bridge is disabled, Firebird falls back to UnsupportedDatabase
        let mut disabled_cfg = cfg.clone();
        disabled_cfg.jdbc_bridge_enabled = false;
        let disabled_conns = load_connections(&disabled_cfg);
        let fb_disabled = disabled_conns
            .iter()
            .find(|c| c.display_name == "legacy-fb")
            .unwrap()
            .to_listing();
        assert_eq!(fb_disabled.db_type, DbType::Unsupported);
        assert_eq!(
            fb_disabled.unavailable_reason,
            Some(UnavailableReason::UnsupportedDatabase)
        );

        let ssh_resolved = resolve_connection_by_name("bastion-ready", &conns).unwrap();
        match &ssh_resolved.availability {
            ConnectionAvailability::Available(route) => {
                let ssh = route.ssh.as_ref().expect("should have ssh settings");
                assert_eq!(ssh.hops.len(), 2);
                assert_eq!(ssh.hops[0].host, "hop0.secret.internal");
                assert_eq!(ssh.hops[0].user, "hop0_user");
                assert_eq!(ssh.hops[1].host, "jump.secret.internal");
                assert_eq!(ssh.hops[1].port, 2222);
                assert_eq!(ssh.hops[1].user, "bastion_user");
            }
            _ => panic!("expected available ssh route"),
        }

        // Verify redactor scrubs all SSH hop hosts and passwords
        let scrubbed = ssh_resolved.redactor.scrub(
            "failed at hop0.secret.internal with HOP0_SSH_PASSWORD and jump.secret.internal BASTION_SSH_PASSWORD",
        );
        assert!(!scrubbed.contains("hop0.secret.internal"));
        assert!(!scrubbed.contains("HOP0_SSH_PASSWORD"));
        assert!(!scrubbed.contains("jump.secret.internal"));
        assert!(!scrubbed.contains("BASTION_SSH_PASSWORD"));
    }
}
