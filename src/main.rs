use dbeaver_mcp_rs::config::AppConfig;
use dbeaver_mcp_rs::mcp::run_stdio_server;

#[tokio::main]
async fn main() {
    let config = AppConfig::from_env_and_args();
    if let Err(err) = run_stdio_server(config).await {
        // Never log workspace paths, connection URLs, or credentials to stderr.
        eprintln!("dbeaver-mcp-rs exited with I/O error: {err}");
        std::process::exit(1);
    }
}
