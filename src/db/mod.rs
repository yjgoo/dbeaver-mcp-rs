pub mod jdbc;
pub mod mysql;
pub mod oracle;
pub mod postgres;
pub mod sqlite;
pub mod sqlserver;
pub mod value;

use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

use crate::dbeaver::drivers::rewrite_jdbc_url_for_tunnel;
use crate::dbeaver::workspace::{
    ConnectionAvailability, DbType, ExecutionBackend, ResolvedConnection,
};
use crate::guard::{GuardLayer, validate_read_only_sql_with_extras};
use crate::masking::DataMasker;
use crate::ssh::SshTunnel;

#[derive(Debug, Clone, Copy)]
pub struct QueryLimits {
    pub timeout: Duration,
    pub ssh_connect_timeout: Duration,
    pub max_rows: usize,
    pub max_value_length: usize,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QueryResponse {
    pub results: Vec<StatementOutcome>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(untagged)]
pub enum StatementOutcome {
    Rows(RowsResult),
    Error(ErrorEnvelope),
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RowsResult {
    pub columns: Vec<String>,
    pub rows: Vec<Vec<Value>>,
    pub truncated: bool,
    pub row_limit: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub truncated_values: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub masked_values: Option<usize>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ErrorEnvelope {
    pub error: StatementError,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct StatementError {
    pub kind: ErrorKind,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rejected_by: Option<GuardLayer>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorKind {
    Rejected,
    Connection,
    UnknownIdentifier,
    Permission,
    Timeout,
    Other,
}

/// Validate and execute a batch of read-only SQL statements on a resolved DBeaver connection.
/// If SSH tunneling is configured, opens a per-call loopback tunnel and never falls back to direct connect.
/// Applies sensitive-data masking to all returned rows before returning.
pub async fn execute_read_only_batch(
    conn: &ResolvedConnection,
    statements: &[String],
    limits: QueryLimits,
    masker: &DataMasker,
) -> Result<QueryResponse, String> {
    let route = match &conn.availability {
        ConnectionAvailability::Available(r) => r,
        ConnectionAvailability::Unavailable(reason) => {
            return Err(format!(
                "Connection '{}' is unavailable ({:?})",
                conn.display_name, reason
            ));
        }
    };

    let extra_forbidden: &[String] = match &route.backend {
        ExecutionBackend::Jdbc(jdbc) => &jdbc.extra_forbidden_functions,
        ExecutionBackend::Native(_) => &[],
    };

    // Layer 1 & Layer 2: validate each statement individually before opening SSH or DB connections.
    let validated: Vec<Result<String, StatementError>> = statements
        .iter()
        .map(|sql| {
            validate_read_only_sql_with_extras(sql, conn.db_type, extra_forbidden).map_err(|rej| {
                StatementError {
                    kind: ErrorKind::Rejected,
                    message: conn.redactor.scrub(&rej.message),
                    rejected_by: Some(rej.layer),
                }
            })
        })
        .collect();

    if validated.iter().all(Result::is_err) {
        let results = validated
            .into_iter()
            .map(|r| StatementOutcome::Error(ErrorEnvelope { error: r.unwrap_err() }))
            .collect();
        return Ok(QueryResponse { results });
    }

    let deadline = Instant::now() + limits.timeout;

    // Open per-call SSH tunnel if configured; NEVER fall back to direct DB connection on SSH failure.
    let mut active_tunnel: Option<SshTunnel> = None;
    let mut tls_hostname_override: Option<String> = None;

    let effective_backend = if let (Some(ssh_settings), true) =
        (&route.ssh, conn.db_type != DbType::Sqlite)
    {
        match &route.backend {
            ExecutionBackend::Native(target) => {
                let dest_host = ssh_settings
                    .remote_host
                    .as_deref()
                    .unwrap_or(&target.host);
                let dest_port = ssh_settings.remote_port.unwrap_or(target.port);

                match SshTunnel::open(
                    ssh_settings,
                    dest_host,
                    dest_port,
                    limits.ssh_connect_timeout,
                    deadline,
                )
                .await
                {
                    Ok(tunnel) => {
                        tls_hostname_override = Some(target.host.clone());
                        let mut tunneled = target.clone();
                        tunneled.host = "127.0.0.1".to_string();
                        tunneled.port = tunnel.local_port();
                        tunneled.instance_name = None;
                        active_tunnel = Some(tunnel);
                        ExecutionBackend::Native(tunneled)
                    }
                    Err(ssh_err) => {
                        let kind = if ssh_err.is_timeout() {
                            ErrorKind::Timeout
                        } else {
                            ErrorKind::Connection
                        };
                        let msg = conn.redactor.scrub(&ssh_err.to_string());
                        return Ok(QueryResponse {
                            results: map_connection_errors(&validated, kind, &msg),
                        });
                    }
                }
            }
            ExecutionBackend::Jdbc(jdbc) => {
                let dest_host = ssh_settings
                    .remote_host
                    .as_deref()
                    .or(jdbc.host.as_deref())
                    .unwrap_or("localhost");
                let Some(dest_port) = ssh_settings.remote_port.or(jdbc.port) else {
                    let msg = "SSH tunnel configuration requires a target database port";
                    return Ok(QueryResponse {
                        results: map_connection_errors(&validated, ErrorKind::Connection, msg),
                    });
                };

                match SshTunnel::open(
                    ssh_settings,
                    dest_host,
                    dest_port,
                    limits.ssh_connect_timeout,
                    deadline,
                )
                .await
                {
                    Ok(tunnel) => {
                        let mut tunneled = jdbc.clone();
                        let orig_host = jdbc.host.as_deref().unwrap_or(dest_host);
                        tunneled.jdbc_url = rewrite_jdbc_url_for_tunnel(
                            &jdbc.jdbc_url,
                            orig_host,
                            jdbc.port.or(Some(dest_port)),
                            tunnel.local_port(),
                        );
                        tunneled.host = Some("127.0.0.1".to_string());
                        tunneled.port = Some(tunnel.local_port());
                        active_tunnel = Some(tunnel);
                        ExecutionBackend::Jdbc(tunneled)
                    }
                    Err(ssh_err) => {
                        let kind = if ssh_err.is_timeout() {
                            ErrorKind::Timeout
                        } else {
                            ErrorKind::Connection
                        };
                        let msg = conn.redactor.scrub(&ssh_err.to_string());
                        return Ok(QueryResponse {
                            results: map_connection_errors(&validated, kind, &msg),
                        });
                    }
                }
            }
        }
    } else {
        route.backend.clone()
    };

    let mut results = match (&conn.db_type, &effective_backend) {
        (DbType::Postgresql, ExecutionBackend::Native(target)) => {
            postgres::execute_batch(target, &conn.redactor, &validated, limits, deadline).await
        }
        (DbType::Mysql, ExecutionBackend::Native(target)) => {
            mysql::execute_batch(target, &conn.redactor, &validated, limits, deadline).await
        }
        (DbType::Oracle, ExecutionBackend::Native(target)) => {
            oracle::execute_batch(target, &conn.redactor, &validated, limits, deadline).await
        }
        (DbType::SqlServer, ExecutionBackend::Native(target)) => {
            sqlserver::execute_batch(
                target,
                tls_hostname_override.as_deref(),
                &conn.redactor,
                &validated,
                limits,
                deadline,
            )
            .await
        }
        (DbType::Sqlite, ExecutionBackend::Native(target)) => {
            sqlite::execute_batch(target, &conn.redactor, &validated, limits, deadline).await
        }
        (DbType::Jdbc, ExecutionBackend::Jdbc(target)) => {
            jdbc::execute_batch(target, &conn.redactor, &validated, limits, deadline).await
        }
        _ => {
            if let Some(tunnel) = active_tunnel {
                tunnel.close().await;
            }
            return Err(format!(
                "Connection '{}' uses an unsupported database type",
                conn.display_name
            ));
        }
    };

    if let Some(tunnel) = active_tunnel {
        tunnel.close().await;
    }

    if masker.is_enabled() {
        for outcome in &mut results {
            if let StatementOutcome::Rows(rows_res) = outcome {
                let masked = masker.mask_rows(&rows_res.columns, &mut rows_res.rows);
                if masked > 0 {
                    rows_res.masked_values = Some(masked);
                }
            }
        }
    }

    Ok(QueryResponse { results })
}

fn map_connection_errors(
    validated: &[Result<String, StatementError>],
    kind: ErrorKind,
    msg: &str,
) -> Vec<StatementOutcome> {
    validated
        .iter()
        .map(|r| match r {
            Err(guard_err) => StatementOutcome::Error(ErrorEnvelope {
                error: guard_err.clone(),
            }),
            Ok(_) => StatementOutcome::Error(ErrorEnvelope {
                error: StatementError {
                    kind,
                    message: msg.to_string(),
                    rejected_by: None,
                },
            }),
        })
        .collect()
}
