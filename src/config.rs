use std::collections::HashSet;
use std::env;
use std::path::PathBuf;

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
    pub allowed_connections: Option<HashSet<String>>,
    pub denied_connections: HashSet<String>,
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
            allowed_connections: None,
            denied_connections: HashSet::new(),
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

        if let Ok(v) = env::var("DBEAVERMCP_DBEAVER_WORKSPACE_DIR")
            && !v.trim().is_empty()
        {
            cfg.workspace_dir = PathBuf::from(v.trim());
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
        if let Ok(v) = env::var("DBEAVERMCP_ALLOWED_CONNECTIONS")
            && !v.trim().is_empty()
        {
            cfg.allowed_connections = Some(parse_csv_set(&v));
        }
        if let Ok(v) = env::var("DBEAVERMCP_DENIED_CONNECTIONS")
            && !v.trim().is_empty()
        {
            cfg.denied_connections = parse_csv_set(&v);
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

fn parse_csv_set(input: &str) -> HashSet<String> {
    input
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .collect()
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
