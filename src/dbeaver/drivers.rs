use std::collections::{HashMap, HashSet};
use std::env;
use std::fmt;
use std::path::{Path, PathBuf};

use quick_xml::Reader;
use quick_xml::events::{BytesStart, Event};
use serde::Deserialize;

use crate::config::{AppConfig, default_dbeaver_drivers_home};

/// Declarative per-dialect override loaded from `<databases_dir>/<provider>[/<driver>]/dialect.json`.
///
/// SECURITY: Strictly declarative JSON only — zero scripting or dynamic code execution.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DialectSpec {
    #[serde(default)]
    pub driver_class: Option<String>,
    #[serde(default)]
    pub forbidden_functions: Vec<String>,
    #[serde(default)]
    pub connection_properties: HashMap<String, String>,
    #[serde(default)]
    pub read_only_transaction_sql: Option<String>,
    #[serde(default)]
    pub url_template: Option<String>,
    #[serde(default)]
    pub default_port: Option<u16>,
    #[serde(default)]
    pub requires_credentials: Option<bool>,
}

/// Internal connection target executed via the Generic JDBC Bridge micro-worker.
/// `Debug` intentionally redacts all URLs, credentials, hostnames, and local filesystem paths.
#[derive(Clone)]
pub struct JdbcTarget {
    pub provider: String,
    pub driver: String,
    pub jdbc_url: String,
    pub host: Option<String>,
    pub port: Option<u16>,
    pub username: String,
    pub password: String,
    pub properties: HashMap<String, String>,
    pub driver_class: Option<String>,
    pub driver_jars: Vec<PathBuf>,
    pub java_exe: PathBuf,
    pub extra_forbidden_functions: Vec<String>,
    pub read_only_transaction_sql: Option<String>,
    pub url_embedded_secrets: Vec<String>,
}

impl fmt::Debug for JdbcTarget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JdbcTarget")
            .field("provider", &self.provider)
            .field("driver", &self.driver)
            .field("jdbc_url", &"[REDACTED]")
            .field("host", &"[REDACTED]")
            .field("port", &"[REDACTED]")
            .field("username", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("driver_jars_count", &self.driver_jars.len())
            .finish()
    }
}

/// Metadata parsed for one `<driver>` entry inside DBeaver's `drivers.xml`.
#[derive(Debug, Clone, Default)]
pub struct DriverXmlEntry {
    pub provider: String,
    pub driver_id: String,
    pub class_name: Option<String>,
    pub sample_url: Option<String>,
    pub default_port: Option<u16>,
    pub jars: Vec<PathBuf>,
}

/// Parsed cache of DBeaver's `drivers.xml` + resolved paths for one catalog load.
#[derive(Debug, Clone, Default)]
pub struct DriverCatalog {
    /// Keyed by `(provider_lowercase, driver_id_lowercase)`.
    by_provider_driver: HashMap<(String, String), DriverXmlEntry>,
    /// Fallback index keyed by `driver_id_lowercase` alone (DBeaver driver IDs are globally unique).
    by_driver_id: HashMap<String, DriverXmlEntry>,
    pub databases_dir: Option<PathBuf>,
    pub java_exe: Option<PathBuf>,
}

/// Resolved driver artifacts and dialect settings for a single JDBC connection.
#[derive(Debug, Clone)]
pub struct ResolvedDriver {
    pub driver_class: Option<String>,
    pub jars: Vec<PathBuf>,
    pub sample_url: Option<String>,
    pub default_port: Option<u16>,
    pub extra_forbidden_functions: Vec<String>,
    pub extra_properties: HashMap<String, String>,
    pub read_only_transaction_sql: Option<String>,
    pub requires_credentials: Option<bool>,
}

impl DriverCatalog {
    pub fn load(config: &AppConfig) -> Self {
        let drivers_home = resolve_drivers_home(config);
        let dbeaver_home = config.dbeaver_home.clone().or_else(discover_dbeaver_home);
        let drivers_xml_path = config.dbeaver_drivers_file.clone().unwrap_or_else(|| {
            config
                .workspace_dir
                .join(".metadata")
                .join(".config")
                .join("drivers.xml")
        });

        let mut catalog = Self {
            by_provider_driver: HashMap::new(),
            by_driver_id: HashMap::new(),
            databases_dir: resolve_databases_dir(config),
            java_exe: find_java_executable(config, dbeaver_home.as_deref()),
        };

        if drivers_xml_path.is_file() {
            if let Ok(xml) = std::fs::read_to_string(&drivers_xml_path) {
                for entry in parse_drivers_xml(&xml, &drivers_home, dbeaver_home.as_deref()) {
                    let p_key = entry.provider.to_ascii_lowercase();
                    let d_key = entry.driver_id.to_ascii_lowercase();
                    catalog
                        .by_driver_id
                        .entry(d_key.clone())
                        .or_insert_with(|| entry.clone());
                    catalog.by_provider_driver.insert((p_key, d_key), entry);
                }
            }
        }

        catalog
    }

    /// Resolve JDBC JARs, driver class, URL template, and declarative dialect security rules
    /// by merging built-in provider defaults, DBeaver's `drivers.xml`, and optional drop-in `databases/`.
    pub fn resolve_driver(&self, provider: &str, driver: &str) -> ResolvedDriver {
        let p_low = provider.trim().to_ascii_lowercase();
        let d_low = driver.trim().to_ascii_lowercase();

        let xml_entry = self
            .by_provider_driver
            .get(&(p_low.clone(), d_low.clone()))
            .or_else(|| self.by_driver_id.get(&d_low));

        let mut driver_class = xml_entry.and_then(|e| e.class_name.clone());
        let mut sample_url = xml_entry.and_then(|e| e.sample_url.clone());
        let mut default_port = xml_entry.and_then(|e| e.default_port);
        let mut jars: Vec<PathBuf> = xml_entry.map(|e| e.jars.clone()).unwrap_or_default();

        // Start with built-in provider security defaults (safe read-only forbidden functions)
        let mut forbidden_set: Vec<String> = builtin_provider_forbidden_functions(&p_low, &d_low)
            .iter()
            .map(|s| (*s).to_string())
            .collect();
        let mut extra_properties: HashMap<String, String> = HashMap::new();
        let mut read_only_transaction_sql: Option<String> = None;
        let mut requires_credentials: Option<bool> = None;

        // Apply optional drop-in overrides from `<databases_dir>/<provider>/` and `<databases_dir>/<provider>/<driver>/`
        if let Some(db_dir) = &self.databases_dir {
            let mut dropin_jars: Vec<PathBuf> = Vec::new();
            let mut apply_dir = |dir: &Path| {
                if !dir.is_dir() {
                    return;
                }
                let local_jars = collect_jars_in_dir(dir);
                if !local_jars.is_empty() {
                    dropin_jars = local_jars;
                }
                let dialect_path = dir.join("dialect.json");
                if dialect_path.is_file() {
                    if let Ok(raw) = std::fs::read_to_string(&dialect_path) {
                        if let Ok(spec) = serde_json::from_str::<DialectSpec>(&raw) {
                            if let Some(cls) = spec.driver_class.filter(|s| !s.trim().is_empty()) {
                                driver_class = Some(cls.trim().to_string());
                            }
                            if let Some(tpl) = spec.url_template.filter(|s| !s.trim().is_empty()) {
                                sample_url = Some(tpl.trim().to_string());
                            }
                            if let Some(port) = spec.default_port {
                                default_port = Some(port);
                            }
                            if let Some(ro_sql) =
                                spec.read_only_transaction_sql.filter(|s| !s.trim().is_empty())
                            {
                                read_only_transaction_sql = Some(ro_sql.trim().to_string());
                            }
                            if spec.requires_credentials.is_some() {
                                requires_credentials = spec.requires_credentials;
                            }
                            for f in spec.forbidden_functions {
                                let trimmed = f.trim().to_ascii_lowercase();
                                if !trimmed.is_empty() && !forbidden_set.contains(&trimmed) {
                                    forbidden_set.push(trimmed);
                                }
                            }
                            for (k, v) in spec.connection_properties {
                                extra_properties.insert(k, v);
                            }
                        }
                    }
                }
            };

            if is_safe_path_segment(&p_low) {
                let provider_dir = db_dir.join(&p_low);
                apply_dir(&provider_dir);
                if is_safe_path_segment(&d_low) {
                    apply_dir(&provider_dir.join(&d_low));
                }
            }

            // Drop-in JARs override DBeaver JARs when present.
            if !dropin_jars.is_empty() {
                jars = dropin_jars;
            }
        }

        // Deduplicate JAR paths while preserving order
        let mut seen = HashSet::new();
        jars.retain(|p| seen.insert(p.clone()));

        ResolvedDriver {
            driver_class,
            jars,
            sample_url,
            default_port,
            extra_forbidden_functions: forbidden_set,
            extra_properties,
            read_only_transaction_sql,
            requires_credentials,
        }
    }
}

/// Built-in read-only safety defaults for popular databases routed through the Generic JDBC Bridge.
pub fn builtin_provider_forbidden_functions(provider: &str, driver: &str) -> &'static [&'static str] {
    if provider.contains("clickhouse") || driver.contains("clickhouse") {
        return &[
            "url",
            "remote",
            "remotesecure",
            "s3",
            "s3cluster",
            "hdfs",
            "hdfscluster",
            "file",
            "mysql",
            "postgresql",
            "jdbc",
            "odbc",
            "mongodb",
            "redis",
            "executable",
            "input",
            "sleep",
            "sleepeachrow",
            "throwif",
        ];
    }

    if provider.contains("duckdb") || driver.contains("duckdb") {
        return &[
            "read_csv",
            "read_csv_auto",
            "read_parquet",
            "read_json",
            "read_json_auto",
            "read_ndjson",
            "read_ndjson_auto",
            "read_text",
            "read_blob",
            "parquet_scan",
            "parquet_metadata",
            "glob",
            "http_get",
            "postgres_scan",
            "postgres_attach",
            "sqlite_scan",
            "sqlite_attach",
            "mysql_attach",
            "iceberg_scan",
            "delta_scan",
            "getenv",
            "current_setting",
        ];
    }

    if provider.contains("h2") || driver.contains("h2") {
        return &[
            "file_read",
            "file_write",
            "csvread",
            "csvwrite",
            "link_schema",
        ];
    }

    if provider.contains("kingbase") || driver.contains("kingbase") || provider.contains("opengauss")
    {
        return &[
            "pg_read_file",
            "pg_read_binary_file",
            "pg_ls_dir",
            "pg_terminate_backend",
            "pg_cancel_backend",
            "pg_sleep",
            "set_config",
            "current_setting",
            "dblink",
            "dblink_exec",
            "lo_import",
            "lo_export",
            "nextval",
            "setval",
        ];
    }

    if provider == "dm"
        || provider.contains("dameng")
        || driver.starts_with("dm")
        || driver.contains("dameng")
    {
        return &[
            "utl_http.request",
            "utl_file.fopen",
            "dbms_lock.sleep",
            "dbms_pipe.send_message",
            "sf_set_para_value",
            "sp_set_para_value",
        ];
    }

    &[]
}

/// Check whether a JDBC URL points to a local embedded/file database that normally has no user/password.
pub fn is_embedded_jdbc_url(jdbc_url: &str) -> bool {
    let lower = jdbc_url.trim().to_ascii_lowercase();
    lower.starts_with("jdbc:duckdb:")
        || lower.starts_with("jdbc:sqlite:")
        || lower.starts_with("jdbc:h2:file:")
        || lower.starts_with("jdbc:h2:mem:")
        || lower.starts_with("jdbc:h2:./")
        || lower.starts_with("jdbc:h2:~/")
        || lower.starts_with("jdbc:hsqldb:file:")
        || lower.starts_with("jdbc:hsqldb:mem:")
        || lower.starts_with("jdbc:derby:")
        || lower.starts_with("jdbc:ucanaccess:")
}

/// Build a JDBC URL from an explicit `url` field or by expanding a DBeaver sample URL template.
pub fn build_jdbc_url(
    explicit_url: Option<&str>,
    sample_url: Option<&str>,
    host: Option<&str>,
    port: Option<&str>,
    default_port: Option<u16>,
    database: Option<&str>,
) -> Option<String> {
    if let Some(u) = explicit_url.map(str::trim).filter(|s| !s.is_empty()) {
        return Some(u.to_string());
    }
    let tpl = sample_url.map(str::trim).filter(|s| !s.is_empty())?;
    let host_val = host.map(str::trim).filter(|s| !s.is_empty()).unwrap_or("localhost");
    let port_val = port
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .or_else(|| default_port.map(|p| p.to_string()))
        .unwrap_or_default();
    let db_val = database.map(str::trim).unwrap_or_default();

    let mut out = tpl.to_string();
    // Handle optional DBeaver template segments like `[:{port}]`, `[/{database}]`, `[;{database}]`
    if port_val.is_empty() {
        out = out.replace("[:{port}]", "");
    } else {
        out = out.replace("[:{port}]", &format!(":{port_val}"));
    }
    if db_val.is_empty() {
        out = out.replace("[/{database}]", "");
        out = out.replace("[;{database}]", "");
        out = out.replace("[/{folder}]", "");
    } else {
        out = out.replace("[/{database}]", &format!("/{db_val}"));
        out = out.replace("[;{database}]", &format!(";{db_val}"));
        out = out.replace("[/{folder}]", &format!("/{db_val}"));
    }

    out = out
        .replace("{host}", host_val)
        .replace("{port}", &port_val)
        .replace("{database}", db_val)
        .replace("{server}", host_val)
        .replace("{file}", db_val)
        .replace("{folder}", db_val);

    // Strip any leftover optional brackets `[...]` cleanly if placeholder was filled
    out = out.replace('[', "").replace(']', "");

    if out.contains('{') || out.is_empty() {
        return None;
    }
    Some(out)
}

/// Extract `(host, port)` from a generic JDBC URL (`jdbc:<proto>://host[:port]/...`) for SSH tunneling.
pub fn extract_host_port_from_jdbc_url(jdbc_url: &str) -> (Option<String>, Option<u16>) {
    let Some(scheme_pos) = jdbc_url.find("://") else {
        return (None, None);
    };
    let rest = &jdbc_url[scheme_pos + 3..];
    let authority_end = rest.find(['/', '?', ';']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let host_port_list = match authority.rfind('@') {
        Some(idx) => &authority[idx + 1..],
        None => authority,
    };
    let first = host_port_list.split(',').next().unwrap_or(host_port_list).trim();
    if first.is_empty() {
        return (None, None);
    }
    if let Some(ipv6_rest) = first.strip_prefix('[') {
        if let Some((ip, after)) = ipv6_rest.split_once(']') {
            let port = after.strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
            return (Some(ip.to_string()), port);
        }
    }
    if let Some((h, p)) = first.rsplit_once(':') {
        if let Ok(port) = p.parse::<u16>() {
            return ((!h.is_empty()).then(|| h.to_string()), Some(port));
        }
    }
    (Some(first.to_string()), None)
}

/// Rewrite the authority host/port inside a JDBC URL to `127.0.0.1:<local_port>` when routing
/// through a local SSH loopback tunnel.
pub fn rewrite_jdbc_url_for_tunnel(
    jdbc_url: &str,
    orig_host: &str,
    orig_port: Option<u16>,
    local_port: u16,
) -> String {
    if let Some(scheme_pos) = jdbc_url.find("://") {
        let prefix = &jdbc_url[..scheme_pos + 3];
        let rest = &jdbc_url[scheme_pos + 3..];
        let authority_end = rest.find(['/', '?', ';']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        let suffix = &rest[authority_end..];

        let userinfo = match authority.rfind('@') {
            Some(idx) => &authority[..=idx],
            None => "",
        };
        return format!("{prefix}{userinfo}127.0.0.1:{local_port}{suffix}");
    }

    // Fallback for non-`://` JDBC URLs (e.g., `jdbc:firebirdsql:host/3050:db` or `jdbc:informix-sqli://...`)
    if let Some(port) = orig_port {
        let colon = format!("{orig_host}:{port}");
        if jdbc_url.contains(&colon) {
            return jdbc_url.replacen(&colon, &format!("127.0.0.1:{local_port}"), 1);
        }
        let slash = format!("{orig_host}/{port}");
        if jdbc_url.contains(&slash) {
            return jdbc_url.replacen(&slash, &format!("127.0.0.1/{local_port}"), 1);
        }
    }
    if !orig_host.is_empty() && jdbc_url.contains(orig_host) {
        return jdbc_url.replacen(orig_host, &format!("127.0.0.1:{local_port}"), 1);
    }
    jdbc_url.to_string()
}

/// Extract any credentials embedded in a generic JDBC URL (userinfo or query/semicolon params)
/// so they are always registered in the per-connection `Redactor`.
pub fn extract_embedded_jdbc_secrets(jdbc_url: &str) -> (Option<String>, Option<String>, Vec<String>) {
    let mut user = None;
    let mut password = None;
    let mut secrets = Vec::new();

    if let Some(scheme_pos) = jdbc_url.find("://") {
        let rest = &jdbc_url[scheme_pos + 3..];
        let authority_end = rest.find(['/', '?', ';']).unwrap_or(rest.len());
        let authority = &rest[..authority_end];
        if let Some((userinfo, _)) = authority.rsplit_once('@') {
            if let Some((u, p)) = userinfo.split_once(':') {
                if !u.is_empty() {
                    secrets.push(u.to_string());
                    user = Some(u.to_string());
                }
                if !p.is_empty() {
                    secrets.push(p.to_string());
                    password = Some(p.to_string());
                }
            } else if !userinfo.is_empty() {
                secrets.push(userinfo.to_string());
                user = Some(userinfo.to_string());
            }
        }
    }

    // Scan `?k=v&...` or `;k=v;...` tail for embedded credentials
    if let Some(idx) = jdbc_url.find(['?', ';']) {
        let tail = &jdbc_url[idx + 1..];
        for part in tail.split(['&', ';']) {
            if let Some((k, v)) = part.split_once('=') {
                let kl = k.trim().to_ascii_lowercase();
                let val = v.trim();
                if val.is_empty() {
                    continue;
                }
                if matches!(kl.as_str(), "user" | "username" | "uid") {
                    secrets.push(val.to_string());
                    if user.is_none() {
                        user = Some(val.to_string());
                    }
                } else if matches!(kl.as_str(), "password" | "pwd" | "pass" | "token") {
                    secrets.push(val.to_string());
                    if password.is_none() {
                        password = Some(val.to_string());
                    }
                }
            }
        }
    }

    (user, password, secrets)
}

/// Parse DBeaver's `drivers.xml` and resolve every driver's local JAR files.
pub fn parse_drivers_xml(
    xml: &str,
    drivers_home: &Path,
    dbeaver_home: Option<&Path>,
) -> Vec<DriverXmlEntry> {
    let mut reader = Reader::from_str(xml);
    reader.config_mut().trim_text(true);

    let mut entries = Vec::new();
    let mut current_provider: Option<String> = None;
    let mut current_driver: Option<DriverXmlEntry> = None;
    let mut current_library_disabled = false;

    loop {
        match reader.read_event() {
            Ok(Event::Start(e)) => {
                handle_xml_open(
                    &e,
                    false,
                    drivers_home,
                    dbeaver_home,
                    &mut current_provider,
                    &mut current_driver,
                    &mut current_library_disabled,
                    &mut entries,
                );
            }
            Ok(Event::Empty(e)) => {
                handle_xml_open(
                    &e,
                    true,
                    drivers_home,
                    dbeaver_home,
                    &mut current_provider,
                    &mut current_driver,
                    &mut current_library_disabled,
                    &mut entries,
                );
            }
            Ok(Event::End(e)) => {
                let name = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
                match name.as_str() {
                    "library" => {
                        current_library_disabled = false;
                    }
                    "driver" => {
                        if let Some(drv) = current_driver.take() {
                            entries.push(drv);
                        }
                    }
                    "provider" => {
                        current_provider = None;
                    }
                    _ => {}
                }
            }
            Ok(Event::Eof) | Err(_) => break,
            _ => {}
        }
    }

    entries
}

#[allow(clippy::too_many_arguments)]
fn handle_xml_open(
    e: &BytesStart<'_>,
    is_empty: bool,
    drivers_home: &Path,
    dbeaver_home: Option<&Path>,
    current_provider: &mut Option<String>,
    current_driver: &mut Option<DriverXmlEntry>,
    current_library_disabled: &mut bool,
    entries: &mut Vec<DriverXmlEntry>,
) {
    let tag = String::from_utf8_lossy(e.name().as_ref()).to_ascii_lowercase();
    let attrs = collect_attrs(e);

    match tag.as_str() {
        "provider" => {
            if !is_empty {
                *current_provider = attrs.get("id").cloned();
            }
        }
        "driver" => {
            let provider = current_provider.clone().unwrap_or_default();
            let driver_id = attrs.get("id").cloned().unwrap_or_default();
            if driver_id.is_empty() {
                return;
            }
            let entry = DriverXmlEntry {
                provider,
                driver_id,
                class_name: attrs
                    .get("class")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                sample_url: attrs
                    .get("url")
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty()),
                default_port: attrs
                    .get("port")
                    .and_then(|s| s.trim().parse::<u16>().ok())
                    .filter(|&p| p > 0),
                jars: Vec::new(),
            };
            if is_empty {
                entries.push(entry);
            } else {
                *current_driver = Some(entry);
            }
        }
        "library" => {
            let disabled = attrs
                .get("disabled")
                .map(|v| v.eq_ignore_ascii_case("true"))
                .unwrap_or(false);
            if !disabled {
                if let (Some(drv), Some(path_attr)) = (current_driver.as_mut(), attrs.get("path")) {
                    // Skip maven coordinates (`maven:/group:artifact:version`) here; their resolved
                    // local paths are given in nested `<file path="..."/>` elements.
                    if !path_attr.starts_with("maven:") {
                        add_resolved_jar_path(
                            &mut drv.jars,
                            path_attr,
                            drivers_home,
                            dbeaver_home,
                        );
                    }
                }
            }
            if !is_empty {
                *current_library_disabled = disabled;
            }
        }
        "file" => {
            if !*current_library_disabled {
                if let (Some(drv), Some(path_attr)) = (current_driver.as_mut(), attrs.get("path")) {
                    add_resolved_jar_path(&mut drv.jars, path_attr, drivers_home, dbeaver_home);
                }
            }
        }
        _ => {}
    }
}

fn collect_attrs(e: &BytesStart<'_>) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for attr in e.attributes().flatten() {
        let key = String::from_utf8_lossy(attr.key.as_ref()).to_ascii_lowercase();
        let val = attr
            .unescape_value()
            .map(|c| c.into_owned())
            .unwrap_or_else(|_| String::from_utf8_lossy(&attr.value).into_owned());
        map.insert(key, val);
    }
    map
}

fn add_resolved_jar_path(
    target: &mut Vec<PathBuf>,
    raw_path: &str,
    drivers_home: &Path,
    dbeaver_home: Option<&Path>,
) {
    let expanded = expand_driver_path(raw_path, drivers_home, dbeaver_home);
    if expanded.is_file() {
        if is_jar_file(&expanded) && !target.contains(&expanded) {
            target.push(expanded);
        }
    } else if expanded.is_dir() {
        for jar in collect_jars_in_dir(&expanded) {
            if !target.contains(&jar) {
                target.push(jar);
            }
        }
    }
}

fn expand_driver_path(raw: &str, drivers_home: &Path, dbeaver_home: Option<&Path>) -> PathBuf {
    let mut s = raw.trim().to_string();
    s = s.replace("${drivers_home}", &drivers_home.to_string_lossy());
    if let Some(dh) = dbeaver_home {
        s = s.replace("${dbeaver_home}", &dh.to_string_lossy());
    }
    if let Some(home) = dirs::home_dir() {
        s = s.replace("${home}", &home.to_string_lossy());
        if let Some(rest) = s.strip_prefix("~/").or_else(|| s.strip_prefix("~\\")) {
            return home.join(rest);
        }
    }
    let candidate = PathBuf::from(&s);
    if candidate.is_absolute() {
        candidate
    } else {
        drivers_home.join(candidate)
    }
}

fn resolve_drivers_home(config: &AppConfig) -> PathBuf {
    if let Some(explicit) = &config.dbeaver_drivers_home {
        return explicit.clone();
    }
    // Check sibling `../drivers` relative to workspace_dir first (matches DBeaverData layout
    // and keeps synthetic test workspaces completely isolated from host %APPDATA%).
    if let Some(parent) = config.workspace_dir.parent() {
        let sibling = parent.join("drivers");
        if sibling.is_dir() {
            return sibling;
        }
    }
    default_dbeaver_drivers_home()
}

fn resolve_databases_dir(config: &AppConfig) -> Option<PathBuf> {
    if let Some(explicit) = &config.databases_dir {
        return explicit.is_dir().then(|| explicit.clone());
    }
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("databases");
            if candidate.is_dir() {
                return Some(candidate);
            }
        }
    }
    None
}

fn discover_dbeaver_home() -> Option<PathBuf> {
    let candidates = dbeaver_install_candidates();
    candidates.into_iter().find(|p| p.is_dir())
}

/// Auto-discover a Java runtime executable, prioritizing:
/// 1. Explicit `DBEAVERMCP_JAVA_PATH` override
/// 2. DBeaver's bundled JRE (zero extra install required!)
/// 3. `JAVA_HOME`
/// 4. `java` on `PATH`
pub fn find_java_executable(config: &AppConfig, dbeaver_home: Option<&Path>) -> Option<PathBuf> {
    if let Some(explicit) = &config.java_path {
        return explicit.is_file().then(|| explicit.clone());
    }

    let java_bin = java_binary_name();

    // 1. Check DBeaver's bundled JRE
    let mut homes: Vec<PathBuf> = Vec::new();
    if let Some(dh) = dbeaver_home {
        homes.push(dh.to_path_buf());
    }
    homes.extend(dbeaver_install_candidates());

    for home in homes {
        let candidates = [
            home.join("jre").join("bin").join(java_bin),
            home.join("Contents")
                .join("Eclipse")
                .join("jre")
                .join("Contents")
                .join("Home")
                .join("bin")
                .join(java_bin),
        ];
        for cand in candidates {
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    // 2. Check JAVA_HOME
    if let Ok(java_home) = env::var("JAVA_HOME") {
        let cand = PathBuf::from(java_home.trim()).join("bin").join(java_bin);
        if cand.is_file() {
            return Some(cand);
        }
    }

    // 3. Check PATH
    if let Ok(path_var) = env::var("PATH") {
        for dir in env::split_paths(&path_var) {
            let cand = dir.join(java_bin);
            if cand.is_file() {
                return Some(cand);
            }
        }
    }

    None
}

fn java_binary_name() -> &'static str {
    #[cfg(target_os = "windows")]
    {
        "java.exe"
    }
    #[cfg(not(target_os = "windows"))]
    {
        "java"
    }
}

fn dbeaver_install_candidates() -> Vec<PathBuf> {
    let mut out = Vec::new();

    #[cfg(target_os = "windows")]
    {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            let base = PathBuf::from(local);
            out.push(base.join("DBeaver"));
            out.push(base.join("DBeaverEE"));
            out.push(base.join("DBeaverUltimate"));
        }
        if let Ok(pf) = env::var("ProgramFiles") {
            let base = PathBuf::from(pf);
            out.push(base.join("DBeaver"));
            out.push(base.join("DBeaverEE"));
            out.push(base.join("DBeaverUltimate"));
        }
    }

    #[cfg(target_os = "macos")]
    {
        out.push(PathBuf::from("/Applications/DBeaver.app"));
        out.push(PathBuf::from("/Applications/DBeaverEE.app"));
        out.push(PathBuf::from("/Applications/DBeaverUltimate.app"));
        if let Some(home) = dirs::home_dir() {
            out.push(home.join("Applications").join("DBeaver.app"));
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        out.push(PathBuf::from("/usr/share/dbeaver-ce"));
        out.push(PathBuf::from("/usr/share/dbeaver"));
        out.push(PathBuf::from("/usr/share/dbeaver-ee"));
        out.push(PathBuf::from("/opt/dbeaver"));
    }

    out
}

fn collect_jars_in_dir(dir: &Path) -> Vec<PathBuf> {
    let mut jars: Vec<PathBuf> = match std::fs::read_dir(dir) {
        Ok(rd) => rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.is_file() && is_jar_file(p))
            .collect(),
        Err(_) => Vec::new(),
    };
    jars.sort();
    jars
}

fn is_jar_file(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| e.eq_ignore_ascii_case("jar"))
        .unwrap_or(false)
}

fn is_safe_path_segment(seg: &str) -> bool {
    !seg.is_empty()
        && seg != "."
        && seg != ".."
        && !seg.contains(['/', '\\', ':', '\0'])
        && !seg.contains("..")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn parses_drivers_xml_and_expands_drivers_home() {
        let tmp = TempDir::new().unwrap();
        let drivers_home = tmp.path().join("drivers");
        let jar_dir = drivers_home.join("maven").join("clickhouse");
        std::fs::create_dir_all(&jar_dir).unwrap();
        let jar1 = jar_dir.join("clickhouse-jdbc-0.7.jar");
        let jar2 = jar_dir.join("disabled.jar");
        std::fs::write(&jar1, b"PK").unwrap();
        std::fs::write(&jar2, b"PK").unwrap();

        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<drivers>
  <provider id="clickhouse">
    <driver id="yandex_clickhouse" class="com.clickhouse.jdbc.ClickHouseDriver" url="jdbc:clickhouse://{host}[:{port}][/{database}]" port="8123">
      <library type="jar" path="maven:/com.clickhouse:clickhouse-jdbc:RELEASE">
        <file path="${drivers_home}/maven/clickhouse/clickhouse-jdbc-0.7.jar"/>
      </library>
      <library type="jar" disabled="true">
        <file path="${drivers_home}/maven/clickhouse/disabled.jar"/>
      </library>
    </driver>
  </provider>
</drivers>"#;

        let entries = parse_drivers_xml(xml, &drivers_home, None);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].provider, "clickhouse");
        assert_eq!(entries[0].driver_id, "yandex_clickhouse");
        assert_eq!(
            entries[0].class_name.as_deref(),
            Some("com.clickhouse.jdbc.ClickHouseDriver")
        );
        assert_eq!(entries[0].default_port, Some(8123));
        assert_eq!(entries[0].jars, vec![jar1]);
    }

    #[test]
    fn dropin_databases_dir_overrides_jars_and_merges_dialect_json() {
        let tmp = TempDir::new().unwrap();
        let ws = tmp.path().join("workspace6");
        let db_dir = tmp.path().join("databases");
        let dm_dir = db_dir.join("dm");
        std::fs::create_dir_all(&ws).unwrap();
        std::fs::create_dir_all(&dm_dir).unwrap();

        let dm_jar = dm_dir.join("DmJdbcDriver18.jar");
        std::fs::write(&dm_jar, b"PK").unwrap();
        std::fs::write(
            dm_dir.join("dialect.json"),
            r#"{
                "driverClass": "dm.jdbc.driver.DmDriver",
                "forbiddenFunctions": ["custom_danger_fn"],
                "readOnlyTransactionSql": "SET TRANSACTION READ ONLY",
                "connectionProperties": { "loginTimeout": "10" }
            }"#,
        )
        .unwrap();

        let mut cfg = AppConfig::default();
        cfg.workspace_dir = ws;
        cfg.databases_dir = Some(db_dir);

        let catalog = DriverCatalog::load(&cfg);
        let resolved = catalog.resolve_driver("dm", "dm8");
        assert_eq!(
            resolved.driver_class.as_deref(),
            Some("dm.jdbc.driver.DmDriver")
        );
        assert_eq!(resolved.jars, vec![dm_jar]);
        assert_eq!(
            resolved.read_only_transaction_sql.as_deref(),
            Some("SET TRANSACTION READ ONLY")
        );
        assert!(resolved
            .extra_forbidden_functions
            .contains(&"custom_danger_fn".to_string()));
        assert!(resolved
            .extra_forbidden_functions
            .contains(&"sf_set_para_value".to_string()));
        assert_eq!(
            resolved.extra_properties.get("loginTimeout").map(String::as_str),
            Some("10")
        );
    }

    #[test]
    fn rewrites_jdbc_url_for_ssh_tunnel_and_builds_templates() {
        let built = build_jdbc_url(
            None,
            Some("jdbc:clickhouse://{host}[:{port}][/{database}]"),
            Some("ch.internal"),
            Some("8443"),
            Some(8123),
            Some("analytics"),
        )
        .unwrap();
        assert_eq!(built, "jdbc:clickhouse://ch.internal:8443/analytics");

        let (h, p) = extract_host_port_from_jdbc_url(&built);
        assert_eq!(h.as_deref(), Some("ch.internal"));
        assert_eq!(p, Some(8443));

        let tunneled = rewrite_jdbc_url_for_tunnel(&built, "ch.internal", Some(8443), 51234);
        assert_eq!(tunneled, "jdbc:clickhouse://127.0.0.1:51234/analytics");

        let with_user = "jdbc:dm://user:pass@10.0.0.8:5236?schema=SYSDBA";
        let tunneled_dm = rewrite_jdbc_url_for_tunnel(with_user, "10.0.0.8", Some(5236), 55555);
        assert_eq!(tunneled_dm, "jdbc:dm://user:pass@127.0.0.1:55555?schema=SYSDBA");
    }
}
