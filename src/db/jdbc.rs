use std::collections::HashMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::process::Command;

use crate::db::{
    ErrorEnvelope, ErrorKind, QueryLimits, RowsResult, StatementError, StatementOutcome,
};
use crate::dbeaver::drivers::JdbcTarget;
use crate::redact::Redactor;

/// Precompiled zero-dependency Java 17+ micro-worker (`jdbc-bridge/JdbcBridge.java`).
static JDBC_BRIDGE_JAR: &[u8] = include_bytes!("../../jdbc-bridge/jdbc-bridge.jar");

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct BridgeRequest<'a> {
    jdbc_url: &'a str,
    username: &'a str,
    password: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    driver_class: Option<&'a str>,
    driver_jars: Vec<String>,
    properties: &'a HashMap<String, String>,
    statements: Vec<&'a str>,
    max_rows: usize,
    max_value_length: usize,
    timeout_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    read_only_transaction_sql: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BridgeResponse {
    connection_error: Option<BridgeError>,
    #[serde(default)]
    results: Vec<BridgeStatementOutcome>,
}

#[derive(Deserialize)]
struct BridgeError {
    kind: String,
    message: String,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct BridgeStatementOutcome {
    ok: bool,
    #[serde(default)]
    columns: Vec<String>,
    #[serde(default)]
    rows: Vec<Vec<Value>>,
    #[serde(default)]
    truncated: bool,
    #[serde(default)]
    truncated_values: usize,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    message: Option<String>,
}

pub async fn execute_batch(
    target: &JdbcTarget,
    redactor: &Redactor,
    validated_statements: &[Result<String, StatementError>],
    limits: QueryLimits,
    deadline: Instant,
) -> Vec<StatementOutcome> {
    if validated_statements.iter().all(Result::is_err) {
        return validated_statements
            .iter()
            .map(|r| {
                let err = r.as_ref().unwrap_err().clone();
                StatementOutcome::Error(ErrorEnvelope { error: err })
            })
            .collect();
    }

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return validated_statements
            .iter()
            .map(|r| match r {
                Err(e) => StatementOutcome::Error(ErrorEnvelope { error: e.clone() }),
                Ok(_) => timeout_outcome("Time limit reached before launching JDBC worker"),
            })
            .collect();
    }

    let bridge_jar = match ensure_bridge_jar_extracted() {
        Ok(p) => p,
        Err(e) => {
            let msg = redactor.scrub(&format!("Failed to prepare embedded JDBC bridge: {e}"));
            return failure_all(validated_statements, ErrorKind::Other, msg);
        }
    };

    // Only forward statements that already passed Rust Layers 1 & 2 guardrails.
    let valid_sqls: Vec<&str> = validated_statements
        .iter()
        .filter_map(|r| r.as_ref().ok().map(String::as_str))
        .collect();

    let timeout_seconds = remaining.as_secs().max(1);
    let req = BridgeRequest {
        jdbc_url: &target.jdbc_url,
        username: &target.username,
        password: &target.password,
        driver_class: target.driver_class.as_deref(),
        driver_jars: target
            .driver_jars
            .iter()
            .map(|p| p.to_string_lossy().into_owned())
            .collect(),
        properties: &target.properties,
        statements: valid_sqls,
        max_rows: limits.max_rows,
        max_value_length: limits.max_value_length,
        timeout_seconds,
        read_only_transaction_sql: target.read_only_transaction_sql.as_deref(),
    };

    let payload = match serde_json::to_vec(&req) {
        Ok(b) => b,
        Err(e) => {
            let msg = redactor.scrub(&format!("Failed to encode JDBC request: {e}"));
            return failure_all(validated_statements, ErrorKind::Other, msg);
        }
    };

    let mut cmd = Command::new(&target.java_exe);
    cmd.arg("-Xmx256m")
        .arg("-Djava.awt.headless=true")
        .arg("-Dfile.encoding=UTF-8")
        .arg("-jar")
        .arg(&bridge_jar)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    // Prevent flashing a console window on Windows GUI hosts (Antigravity / VS Code / Claude Desktop).
    #[cfg(windows)]
    {
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            let msg = redactor.scrub(&format!("Failed to start Java runtime for JDBC bridge: {e}"));
            return failure_all(validated_statements, ErrorKind::Connection, msg);
        }
    };

    // Pass URL and credentials strictly over stdin pipe (never CLI args or env vars).
    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(&payload).await {
            let _ = child.kill().await;
            let msg = redactor.scrub(&format!("Failed to write request to JDBC bridge: {e}"));
            return failure_all(validated_statements, ErrorKind::Connection, msg);
        }
        let _ = stdin.shutdown().await;
    }

    // Wait with a small grace buffer beyond the internal SQL timeout so Java can finish clean rollback + JSON output.
    let wait_budget = remaining.saturating_add(Duration::from_secs(3));
    let output = match tokio::time::timeout(wait_budget, child.wait_with_output()).await {
        Ok(Ok(o)) => o,
        Ok(Err(e)) => {
            let msg = redactor.scrub(&format!("JDBC bridge process error: {e}"));
            return failure_all(validated_statements, ErrorKind::Connection, msg);
        }
        Err(_) => {
            return validated_statements
                .iter()
                .map(|r| match r {
                    Err(ge) => StatementOutcome::Error(ErrorEnvelope { error: ge.clone() }),
                    Ok(_) => timeout_outcome("Query exceeded call time limit"),
                })
                .collect();
        }
    };

    let stdout_str = String::from_utf8_lossy(&output.stdout);
    let parsed: BridgeResponse = match serde_json::from_str(stdout_str.trim()) {
        Ok(r) => r,
        Err(_) => {
            let stderr_trim = String::from_utf8_lossy(&output.stderr).trim().to_string();
            let raw_msg = if !stderr_trim.is_empty() {
                format!("JDBC bridge failed: {stderr_trim}")
            } else {
                format!(
                    "JDBC bridge exited with status {} without valid response",
                    output.status
                )
            };
            let scrubbed = redactor.scrub(&raw_msg);
            return failure_all(validated_statements, ErrorKind::Connection, scrubbed);
        }
    };

    if let Some(conn_err) = parsed.connection_error {
        let kind = parse_error_kind(&conn_err.kind);
        let msg = redactor.scrub(&conn_err.message);
        return failure_all(validated_statements, kind, msg);
    }

    // Splice Java results back into original batch order alongside any Rust Layer 1/2 rejections.
    let mut bridge_iter = parsed.results.into_iter();
    let mut outcomes = Vec::with_capacity(validated_statements.len());

    for item in validated_statements {
        match item {
            Err(guard_err) => {
                outcomes.push(StatementOutcome::Error(ErrorEnvelope {
                    error: guard_err.clone(),
                }));
            }
            Ok(_) => match bridge_iter.next() {
                Some(res) if res.ok => {
                    outcomes.push(StatementOutcome::Rows(RowsResult {
                        columns: res.columns,
                        rows: res.rows,
                        truncated: res.truncated,
                        row_limit: limits.max_rows,
                        truncated_values: (res.truncated_values > 0)
                            .then_some(res.truncated_values),
                        masked_values: None,
                    }));
                }
                Some(res) => {
                    let kind = parse_error_kind(res.kind.as_deref().unwrap_or("OTHER"));
                    let msg = redactor.scrub(
                        res.message
                            .as_deref()
                            .unwrap_or("JDBC statement execution failed"),
                    );
                    outcomes.push(StatementOutcome::Error(ErrorEnvelope {
                        error: StatementError {
                            kind,
                            message: msg,
                            rejected_by: None,
                        },
                    }));
                }
                None => {
                    outcomes.push(timeout_outcome(
                        "Not run: JDBC bridge returned fewer results than statements",
                    ));
                }
            },
        }
    }

    outcomes
}

/// Extract embedded `jdbc-bridge.jar` to a deterministic versioned file in temp dir using atomic rename.
fn ensure_bridge_jar_extracted() -> std::io::Result<PathBuf> {
    let dir = std::env::temp_dir().join("dbeaver-mcp-rs");
    std::fs::create_dir_all(&dir)?;

    let hash = simple_fnv1a_hex(JDBC_BRIDGE_JAR);
    let target = dir.join(format!(
        "jdbc-bridge-{}-{}.jar",
        env!("CARGO_PKG_VERSION"),
        hash
    ));

    if let Ok(meta) = std::fs::metadata(&target) {
        if meta.is_file() && meta.len() == JDBC_BRIDGE_JAR.len() as u64 {
            return Ok(target);
        }
    }

    let tmp_name = format!(
        ".jdbc-bridge-{}-{}.tmp",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    );
    let tmp_path = dir.join(tmp_name);
    std::fs::write(&tmp_path, JDBC_BRIDGE_JAR)?;

    // Rename into place; if another process won the race, verify target exists and clean up temp file.
    if std::fs::rename(&tmp_path, &target).is_err() {
        let _ = std::fs::remove_file(&tmp_path);
        if !target.is_file() {
            std::fs::write(&target, JDBC_BRIDGE_JAR)?;
        }
    }

    Ok(target)
}

fn simple_fnv1a_hex(bytes: &[u8]) -> String {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    format!("{h:016x}")
}

fn parse_error_kind(raw: &str) -> ErrorKind {
    match raw.trim().to_ascii_uppercase().as_str() {
        "CONNECTION" => ErrorKind::Connection,
        "UNKNOWN_IDENTIFIER" => ErrorKind::UnknownIdentifier,
        "PERMISSION" => ErrorKind::Permission,
        "TIMEOUT" => ErrorKind::Timeout,
        "REJECTED" => ErrorKind::Rejected,
        _ => ErrorKind::Other,
    }
}

fn failure_all(
    validated_statements: &[Result<String, StatementError>],
    kind: ErrorKind,
    msg: String,
) -> Vec<StatementOutcome> {
    validated_statements
        .iter()
        .map(|r| match r {
            Err(ge) => StatementOutcome::Error(ErrorEnvelope { error: ge.clone() }),
            Ok(_) => StatementOutcome::Error(ErrorEnvelope {
                error: StatementError {
                    kind,
                    message: msg.clone(),
                    rejected_by: None,
                },
            }),
        })
        .collect()
}

fn timeout_outcome(msg: &str) -> StatementOutcome {
    StatementOutcome::Error(ErrorEnvelope {
        error: StatementError {
            kind: ErrorKind::Timeout,
            message: msg.to_string(),
            rejected_by: None,
        },
    })
}
