use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::config::AppConfig;
use crate::db::{QueryLimits, execute_read_only_batch};
use crate::dbeaver::workspace::{
    ConnectionListing, load_connections_with_agent, resolve_connection_by_name,
};
use crate::masking::DataMasker;
use crate::ssh::probe_agent_available;

const SUPPORTED_PROTOCOL_VERSIONS: &[&str] = &[
    "2025-11-25",
    "2025-06-18",
    "2025-03-26",
    "2024-11-05",
];
const DEFAULT_PROTOCOL_VERSION: &str = "2025-03-26";

#[derive(Debug, Deserialize)]
struct JsonRpcRequest {
    #[allow(dead_code)]
    jsonrpc: Option<String>,
    #[serde(default)]
    id: Option<Value>,
    method: String,
    #[serde(default)]
    params: Option<Value>,
}

#[derive(Debug, Serialize)]
struct JsonRpcResponse {
    jsonrpc: &'static str,
    id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    error: Option<JsonRpcError>,
}

#[derive(Debug, Serialize)]
struct JsonRpcError {
    code: i64,
    message: String,
}

#[derive(Debug, Serialize)]
struct ConnectionsEnvelope {
    connections: Vec<ConnectionListing>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct ExecuteQueryArgs {
    connection_name: String,
    statements: Vec<String>,
    #[serde(default)]
    timeout_in_seconds: Option<u64>,
    #[serde(default)]
    max_rows: Option<usize>,
}

/// Run the MCP server over stdio until stdin reaches EOF.
pub async fn run_stdio_server(config: AppConfig) -> std::io::Result<()> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut reader = BufReader::new(stdin);
    let mut line = String::new();

    loop {
        line.clear();
        let bytes_read = reader.read_line(&mut line).await?;
        if bytes_read == 0 {
            break;
        }
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        if let Some(resp) = handle_raw_message(trimmed, &config).await {
            let mut encoded = serde_json::to_string(&resp)
                .expect("JSON-RPC response must always serialize");
            encoded.push('\n');
            stdout.write_all(encoded.as_bytes()).await?;
            stdout.flush().await?;
        }
    }

    Ok(())
}

/// Handle a single raw JSON-RPC message line; returns `None` for notifications.
pub async fn handle_raw_message(raw: &str, config: &AppConfig) -> Option<Value> {
    let req: JsonRpcRequest = match serde_json::from_str(raw) {
        Ok(r) => r,
        Err(e) => {
            return Some(
                serde_json::to_value(JsonRpcResponse {
                    jsonrpc: "2.0",
                    id: Value::Null,
                    result: None,
                    error: Some(JsonRpcError {
                        code: -32700,
                        message: format!("Parse error: {e}"),
                    }),
                })
                .unwrap(),
            );
        }
    };

    // Notifications (no `id`) must not produce a JSON-RPC response.
    let Some(id) = req.id else {
        return None;
    };

    let response = dispatch_request(id, &req.method, req.params, config).await;
    Some(serde_json::to_value(response).unwrap())
}

async fn dispatch_request(
    id: Value,
    method: &str,
    params: Option<Value>,
    config: &AppConfig,
) -> JsonRpcResponse {
    match method {
        "initialize" => {
            let requested = params
                .as_ref()
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str);
            let negotiated = match requested {
                Some(v) if SUPPORTED_PROTOCOL_VERSIONS.contains(&v) => v,
                _ => DEFAULT_PROTOCOL_VERSION,
            };
            ok_response(
                id,
                json!({
                    "protocolVersion": negotiated,
                    "capabilities": {
                        "tools": {
                            "listChanged": false
                        }
                    },
                    "serverInfo": {
                        "name": "dbeaver-mcp-rs",
                        "version": env!("CARGO_PKG_VERSION")
                    }
                }),
            )
        }
        "ping" => ok_response(id, json!({})),
        "tools/list" => ok_response(id, tools_list_result(config)),
        "tools/call" => handle_tool_call(id, params, config).await,
        "resources/list" => ok_response(id, json!({ "resources": [] })),
        "prompts/list" => ok_response(id, json!({ "prompts": [] })),
        _ => err_response(id, -32601, format!("Method not found: {method}")),
    }
}

fn tools_list_result(config: &AppConfig) -> Value {
    json!({
        "tools": [
            {
                "name": "list_available_connections",
                "title": "List DBeaver connections (privacy-safe)",
                "description": "Lists available DBeaver connections across projects using only connectionName, project, name, dbType, and availability status. Connection URLs, hosts, ports, database names, and credentials are never exposed.",
                "inputSchema": {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": false
                },
                "annotations": {
                    "title": "List DBeaver connections",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": false
                }
            },
            {
                "name": "execute_read_only_query",
                "title": "Run read-only SQL",
                "description": "Runs one or more read-only SQL statements on a DBeaver connection (identified by connectionName) under 4-layer read-only protection (lexical guard, AST syntax guard, read-only transaction, mandatory rollback), with automatic sensitive-data masking on results and secret redaction on errors.",
                "inputSchema": {
                    "type": "object",
                    "properties": {
                        "connectionName": {
                            "type": "string",
                            "description": "The connectionName returned by list_available_connections."
                        },
                        "statements": {
                            "type": "array",
                            "items": { "type": "string" },
                            "minItems": 1,
                            "maxItems": config.max_statements,
                            "description": "SQL statements, one statement per item, executed in order."
                        },
                        "timeoutInSeconds": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": config.timeout_seconds,
                            "description": format!("Time limit for the entire call in seconds (default {}, max {}).", config.timeout_seconds, config.timeout_seconds)
                        },
                        "maxRows": {
                            "type": "integer",
                            "minimum": 1,
                            "maximum": config.max_rows_ceiling,
                            "description": format!("Maximum rows returned per statement (default {}, max {}).", config.default_max_rows, config.max_rows_ceiling)
                        }
                    },
                    "required": ["connectionName", "statements"],
                    "additionalProperties": false
                },
                "annotations": {
                    "title": "Run read-only SQL",
                    "readOnlyHint": true,
                    "destructiveHint": false,
                    "idempotentHint": true,
                    "openWorldHint": true
                }
            }
        ]
    })
}

async fn handle_tool_call(
    id: Value,
    params: Option<Value>,
    config: &AppConfig,
) -> JsonRpcResponse {
    let Some(params_obj) = params.and_then(|v| v.as_object().cloned()) else {
        return err_response(id, -32602, "Invalid params: expected object".to_string());
    };

    let Some(tool_name) = params_obj.get("name").and_then(Value::as_str) else {
        return err_response(id, -32602, "Invalid params: missing tool 'name'".to_string());
    };

    let arguments = params_obj
        .get("arguments")
        .cloned()
        .unwrap_or_else(|| json!({}));

    match tool_name {
        "list_available_connections" => {
            let agent_available = probe_agent_available().await;
            let connections = load_connections_with_agent(config, agent_available);
            let listings: Vec<ConnectionListing> =
                connections.iter().map(|c| c.to_listing()).collect();
            let text = serde_json::to_string(&ConnectionsEnvelope {
                connections: listings,
            })
            .unwrap();
            ok_response(id, tool_success(text))
        }
        "execute_read_only_query" => {
            let args: ExecuteQueryArgs = match serde_json::from_value(arguments) {
                Ok(a) => a,
                Err(e) => {
                    return ok_response(id, tool_error(format!("Invalid arguments: {e}")));
                }
            };

            match run_execute_query(args, config).await {
                Ok(text) => ok_response(id, tool_success(text)),
                Err(err_text) => ok_response(id, tool_error(err_text)),
            }
        }
        other => err_response(id, -32602, format!("Unknown tool: {other}")),
    }
}

async fn run_execute_query(
    args: ExecuteQueryArgs,
    config: &AppConfig,
) -> Result<String, String> {
    if args.statements.is_empty() {
        return Err("statements must contain at least one SQL statement".to_string());
    }
    if args.statements.len() > config.max_statements {
        return Err(format!(
            "statements accepts at most {} statements per call, got {}",
            config.max_statements,
            args.statements.len()
        ));
    }
    for (idx, stmt) in args.statements.iter().enumerate() {
        if stmt.trim().is_empty() {
            return Err(format!(
                "statements[{idx}] is empty; every item must hold one SQL statement"
            ));
        }
    }

    let timeout_secs = args.timeout_in_seconds.unwrap_or(config.timeout_seconds);
    if timeout_secs < 1 || timeout_secs > config.timeout_seconds {
        return Err(format!(
            "timeoutInSeconds must be between 1 and {}, got {timeout_secs}",
            config.timeout_seconds
        ));
    }

    let max_rows = args.max_rows.unwrap_or(config.default_max_rows);
    if max_rows < 1 || max_rows > config.max_rows_ceiling {
        return Err(format!(
            "maxRows must be between 1 and {}, got {max_rows}",
            config.max_rows_ceiling
        ));
    }

    let agent_available = probe_agent_available().await;
    let connections = load_connections_with_agent(config, agent_available);
    let resolved = resolve_connection_by_name(&args.connection_name, &connections)
        .map_err(|e| e.to_string())?;

    let limits = QueryLimits {
        timeout: Duration::from_secs(timeout_secs),
        ssh_connect_timeout: Duration::from_secs(config.ssh_connect_timeout_seconds),
        max_rows,
        max_value_length: config.max_value_length,
    };

    let masker = DataMasker::new(config.masking.clone());
    let response = execute_read_only_batch(&resolved, &args.statements, limits, &masker).await?;
    serde_json::to_string(&response).map_err(|e| format!("Failed to encode response: {e}"))
}

fn tool_success(text: String) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": false
    })
}

fn tool_error(text: String) -> Value {
    json!({
        "content": [
            {
                "type": "text",
                "text": text
            }
        ],
        "isError": true
    })
}

fn ok_response(id: Value, result: Value) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: Some(result),
        error: None,
    }
}

fn err_response(id: Value, code: i64, message: String) -> JsonRpcResponse {
    JsonRpcResponse {
        jsonrpc: "2.0",
        id,
        result: None,
        error: Some(JsonRpcError { code, message }),
    }
}
