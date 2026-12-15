use std::collections::HashSet;
use std::env;
use std::path::PathBuf;

/// Sensitive data masking mode for query results returned to the LLM.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MaskingMode {
    /// Disable result-set masking (explicit opt-out).
    Off,
    /// Default: mask secret/PII columns and high-confidence sensitive value patterns (including inside JSON).
    #[default]
    Standard,
    /// Standard + mask generic name/username/IP columns and IPv4 addresses in values.
    Strict,
}

impl MaskingMode {
    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "off" | "none" | "disabled" | "false" | "0" => Some(Self::Off),
            "standard" | "default" | "on" | "true" | "1" => Some(Self::Standard),
            "strict" | "high" => Some(Self::Strict),
            _ => None,
        }
    }
}

/// Configuration for query result-set sensitive data masking.
#[derive(Debug, Clone)]
pub struct MaskingConfig {
    pub mode: MaskingMode,
    /// Additional column names (case-insensitive exact or substring) to fully redact.
    pub extra_columns: HashSet<String>,
    /// Column names (case-insensitive) explicitly exempted from masking.
    pub allow_columns: HashSet<String>,
    /// Optional custom regex patterns whose matches in string values are replaced with `[REDACTED]`.
    pub extra_regexes: Vec<String>,
}

impl Default for MaskingConfig {
    fn default() -> Self {
        Self {
            mode: MaskingMode::Standard,
            extra_columns: HashSet::new(),
            allow_columns: HashSet::new(),
            extra_regexes: Vec::new(),
        }
    }
}

/// Runtime configuration loaded from environment variables and CLI arguments.
#[derive(Debug, Clone)]
pub struct AppConfig {
    pub workspace_dir: PathBuf,
    pub default_max_rows: usize,
    pub max_rows_ceiling: usize,
    pub timeout_seconds: u64,
    pub max_statements: usize,
    pub max_value_length: usize,
    pub ssh_connect_timeout_seconds: u64,
    pub masking: MaskingConfig,
    pub allowed_connections: Option<HashSet<String>>,
    pub denied_connections: HashSet<String>,
    pub jdbc_bridge_enabled: bool,
    pub dbeaver_home: Option<PathBuf>,
    pub dbeaver_drivers_home: Option<PathBuf>,
    pub dbeaver_drivers_file: Option<PathBuf>,
    pub java_path: Option<PathBuf>,
    pub databases_dir: Option<PathBuf>,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            workspace_dir: default_dbeaver_workspace_dir(),
            default_max_rows: 200,
            max_rows_ceiling: 5000,
            timeout_seconds: 30,
            max_statements: 50,
            max_value_length: 65536,
            ssh_connect_timeout_seconds: 15,
            masking: MaskingConfig::default(),
            allowed_connections: None,
            denied_connections: HashSet::new(),
            jdbc_bridge_enabled: true,
            dbeaver_home: None,
            dbeaver_drivers_home: None,
            dbeaver_drivers_file: None,
            java_path: None,
            databases_dir: None,
        }
    }
}

impl AppConfig {
    /// Load configuration from environment variables, then apply CLI overrides.
    pub fn from_env_and_args() -> Self {
        let args: Vec<String> = env::args().skip(1).collect();
        Self::from_env_and_iter(args)
    }

    pub fn from_env_and_iter<I, S>(args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut cfg = Self::default();

        if let Some(v) = env_non_empty("DBEAVERMCP_DBEAVER_WORKSPACE_DIR") {
            cfg.workspace_dir = PathBuf::from(v);
        }
        if let Ok(v) = env::var("DBEAVERMCP_QUERY_DEFAULT_MAX_ROWS")
            && let Ok(n) = v.trim().parse::<usize>()
            && n >= 1
        {
            cfg.default_max_rows = n;
        }
        if let Ok(v) = env::var("DBEAVERMCP_QUERY_MAX_ROWS_CEILING")
            && let Ok(n) = v.trim().parse::<usize>()
            && n >= 1
        {
            cfg.max_rows_ceiling = n;
        }
        if let Ok(v) = env::var("DBEAVERMCP_QUERY_TIMEOUT_SECONDS")
            && let Ok(n) = v.trim().parse::<u64>()
            && n >= 1
        {
            cfg.timeout_seconds = n;
        }
        if let Ok(v) = env::var("DBEAVERMCP_QUERY_MAX_STATEMENTS")
            && let Ok(n) = v.trim().parse::<usize>()
            && n >= 1
        {
            cfg.max_statements = n;
        }
        if let Ok(v) = env::var("DBEAVERMCP_QUERY_MAX_VALUE_LENGTH")
            && let Ok(n) = v.trim().parse::<usize>()
            && n >= 1
        {
            cfg.max_value_length = n;
        }
        if let Ok(v) = env::var("DBEAVERMCP_SSH_CONNECT_TIMEOUT_SECONDS")
            && let Ok(n) = v.trim().parse::<u64>()
            && n >= 1
        {
            cfg.ssh_connect_timeout_seconds = n;
        }
        if let Some(v) = env_non_empty("DBEAVERMCP_MASKING_MODE")
            && let Some(m) = MaskingMode::parse(&v)
        {
            cfg.masking.mode = m;
        }
        if let Some(v) = env_non_empty("DBEAVERMCP_MASKING_EXTRA_COLUMNS") {
            cfg.masking.extra_columns = parse_csv_lower_set(&v);
        }
        if let Some(v) = env_non_empty("DBEAVERMCP_MASKING_ALLOW_COLUMNS") {
            cfg.masking.allow_columns = parse_csv_lower_set(&v);
        }
        if let Some(v) = env_non_empty("DBEAVERMCP_MASKING_EXTRA_REGEX") {
            cfg.masking.extra_regexes = parse_regex_list(&v);
        }
        if let Some(v) = env_non_empty("DBEAVERMCP_ALLOWED_CONNECTIONS") {
            cfg.allowed_connections = Some(parse_csv_set(&v));
        }
        if let Some(v) = env_non_empty("DBEAVERMCP_DENIED_CONNECTIONS") {
            cfg.denied_connections = parse_csv_set(&v);
        }
        if let Ok(v) = env::var("DBEAVERMCP_JDBC_BRIDGE_ENABLED")
            && let Some(b) = parse_bool(&v)
        {
            cfg.jdbc_bridge_enabled = b;
        }
        if let Ok(v) = env::var("DBEAVERMCP_DBEAVER_HOME")
            && !v.trim().is_empty()
        {
            cfg.dbeaver_home = Some(PathBuf::from(v.trim()));
        }
        if let Ok(v) = env::var("DBEAVERMCP_DBEAVER_DRIVERS_HOME")
            && !v.trim().is_empty()
        {
            cfg.dbeaver_drivers_home = Some(PathBuf::from(v.trim()));
        }
        if let Ok(v) = env::var("DBEAVERMCP_DBEAVER_DRIVERS_FILE")
            && !v.trim().is_empty()
        {
            cfg.dbeaver_drivers_file = Some(PathBuf::from(v.trim()));
        }
        if let Ok(v) = env::var("DBEAVERMCP_JAVA_PATH")
            && !v.trim().is_empty()
        {
            cfg.java_path = Some(PathBuf::from(v.trim()));
        }
        if let Ok(v) = env::var("DBEAVERMCP_DATABASES_DIR")
            && !v.trim().is_empty()
        {
            cfg.databases_dir = Some(PathBuf::from(v.trim()));
        }

        for raw in args {
            let arg = raw.as_ref();
            if let Some((key, val)) = arg.split_once('=') {
                let val = val.trim();
                match key {
                    "--dbeavermcp.dbeaver.workspace-dir" | "--workspace-dir" => {
                        if !val.is_empty() {
                            cfg.workspace_dir = PathBuf::from(val);
                        }
                    }
                    "--dbeavermcp.query.default-max-rows" => {
                        if let Ok(n) = val.parse::<usize>()
                            && n >= 1
                        {
                            cfg.default_max_rows = n;
                        }
                    }
                    "--dbeavermcp.query.max-rows-ceiling" => {
                        if let Ok(n) = val.parse::<usize>()
                            && n >= 1
                        {
                            cfg.max_rows_ceiling = n;
                        }
                    }
                    "--dbeavermcp.query.timeout-seconds" => {
                        if let Ok(n) = val.parse::<u64>()
                            && n >= 1
                        {
                            cfg.timeout_seconds = n;
                        }
                    }
                    "--dbeavermcp.query.max-statements" => {
                        if let Ok(n) = val.parse::<usize>()
                            && n >= 1
                        {
                            cfg.max_statements = n;
                        }
                    }
                    "--dbeavermcp.query.max-value-length" => {
                        if let Ok(n) = val.parse::<usize>()
                            && n >= 1
                        {
                            cfg.max_value_length = n;
                        }
                    }
                    "--dbeavermcp.ssh.connect-timeout-seconds" => {
                        if let Ok(n) = val.parse::<u64>()
                            && n >= 1
                        {
                            cfg.ssh_connect_timeout_seconds = n;
                        }
                    }
                    "--dbeavermcp.masking.mode" | "--masking-mode" => {
                        if let Some(m) = MaskingMode::parse(val) {
                            cfg.masking.mode = m;
                        }
                    }
                    "--dbeavermcp.masking.extra-columns" | "--masking-extra-columns" => {
                        if !val.is_empty() {
                            cfg.masking.extra_columns = parse_csv_lower_set(val);
                        }
                    }
                    "--dbeavermcp.masking.allow-columns" | "--masking-allow-columns" => {
                        if !val.is_empty() {
                            cfg.masking.allow_columns = parse_csv_lower_set(val);
                        }
                    }
                    "--dbeavermcp.masking.extra-regex" | "--masking-extra-regex" => {
                        if !val.is_empty() {
                            cfg.masking.extra_regexes = parse_regex_list(val);
                        }
                    }
                    "--allowed-connections" => {
                        if !val.is_empty() {
                            cfg.allowed_connections = Some(parse_csv_set(val));
                        }
                    }
                    "--denied-connections" => {
                        if !val.is_empty() {
                            cfg.denied_connections = parse_csv_set(val);
                        }
                    }
                    "--dbeavermcp.jdbc.enabled" | "--jdbc-bridge-enabled" => {
                        if let Some(b) = parse_bool(val) {
                            cfg.jdbc_bridge_enabled = b;
                        }
                    }
                    "--dbeavermcp.dbeaver.home" | "--dbeaver-home" => {
                        if !val.is_empty() {
                            cfg.dbeaver_home = Some(PathBuf::from(val));
                        }
                    }
                    "--dbeavermcp.dbeaver.drivers-home" | "--dbeaver-drivers-home" => {
                        if !val.is_empty() {
                            cfg.dbeaver_drivers_home = Some(PathBuf::from(val));
                        }
                    }
                    "--dbeavermcp.dbeaver.drivers-file" | "--dbeaver-drivers-file" => {
                        if !val.is_empty() {
                            cfg.dbeaver_drivers_file = Some(PathBuf::from(val));
                        }
                    }
                    "--dbeavermcp.java.path" | "--java-path" => {
                        if !val.is_empty() {
                            cfg.java_path = Some(PathBuf::from(val));
                        }
                    }
                    "--dbeavermcp.databases-dir" | "--databases-dir" => {
                        if !val.is_empty() {
                            cfg.databases_dir = Some(PathBuf::from(val));
                        }
                    }
                    _ => {}
                }
            }
        }

        if cfg.default_max_rows > cfg.max_rows_ceiling {
            cfg.default_max_rows = cfg.max_rows_ceiling;
        }

        cfg
    }

    pub fn is_connection_permitted(&self, display_name: &str, project: &str, name: &str) -> bool {
        let qualified = format!("{project}/{name}");
        let matches = |set: &HashSet<String>| {
            set.contains(display_name) || set.contains(name) || set.contains(&qualified)
        };

        if matches(&self.denied_connections) {
            return false;
        }
        if let Some(allowed) = &self.allowed_connections {
            return matches(allowed);
        }
        true
    }
}

fn env_non_empty(key: &str) -> Option<String> {
    let val = env::var(key).ok()?;
    let trimmed = val.trim();
    // Ignore empty values and unexpanded MCPB `${user_config.*}` placeholders.
    if trimmed.is_empty() || (trimmed.starts_with("${") && trimmed.ends_with('}')) {
        return None;
    }
    Some(trimmed.to_string())
}

fn parse_csv_set(input: &str) -> HashSet<String> {
    input
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_csv_lower_set(input: &str) -> HashSet<String> {
    input
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| s.to_ascii_lowercase())
        .collect()
}

fn parse_regex_list(input: &str) -> Vec<String> {
    input
        .split(";;")
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

fn parse_bool(input: &str) -> Option<bool> {
    match input.trim().to_ascii_lowercase().as_str() {
        "true" | "1" | "yes" | "on" => Some(true),
        "false" | "0" | "no" | "off" => Some(false),
        _ => None,
    }
}

pub fn default_dbeaver_drivers_home() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(roaming) = dirs::config_dir() {
            return roaming.join("DBeaverData").join("drivers");
        }
        if let Ok(appdata) = env::var("APPDATA") {
            return PathBuf::from(appdata).join("DBeaverData").join("drivers");
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            return home.join("Library").join("DBeaverData").join("drivers");
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(data) = dirs::data_local_dir() {
            return data.join("DBeaverData").join("drivers");
        }
    }

    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("DBeaverData")
        .join("drivers")
}

pub fn default_dbeaver_workspace_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        if let Some(roaming) = dirs::config_dir() {
            return roaming.join("DBeaverData").join("workspace6");
        }
        if let Ok(appdata) = env::var("APPDATA") {
            return PathBuf::from(appdata).join("DBeaverData").join("workspace6");
        }
    }

    #[cfg(target_os = "macos")]
    {
        if let Some(home) = dirs::home_dir() {
            return home
                .join("Library")
                .join("DBeaverData")
                .join("workspace6");
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        if let Some(data) = dirs::data_local_dir() {
            return data.join("DBeaverData").join("workspace6");
        }
    }

    dirs::home_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("DBeaverData")
        .join("workspace6")
}
