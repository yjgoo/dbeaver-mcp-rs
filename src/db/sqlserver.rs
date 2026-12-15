use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use futures_util::TryStreamExt;
use rust_decimal::Decimal;
use serde_json::Value;
use tiberius::error::Error as TiberiusError;
use tiberius::{AuthMethod, Client, ColumnData, Config, EncryptionLevel, FromSql, QueryItem, SqlBrowser};
use tokio::net::TcpStream;
use tokio_util::compat::{Compat, TokioAsyncWriteCompatExt};

use crate::db::value::{decimal_to_json, encode_bytes, truncate_string};
use crate::db::{
    ErrorEnvelope, ErrorKind, QueryLimits, RowsResult, StatementError, StatementOutcome,
};
use crate::dbeaver::url::{ParsedTarget, SslPreference};
use crate::redact::Redactor;

pub async fn execute_batch(
    target: &ParsedTarget,
    tls_hostname: Option<&str>,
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
                Ok(_) => timeout_outcome("Time limit reached before connecting"),
            })
            .collect();
    }

    let config = build_tiberius_config(target, tls_hostname, remaining);
    let connect_fut = connect_tiberius(config, target.instance_name.is_some());

    let mut client = match tokio::time::timeout(remaining, connect_fut).await {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let kind = classify_tiberius_error(&e, true);
            let msg = redactor.scrub(&format!("Connection failed: {e}"));
            return connection_failure_all(validated_statements, kind, msg);
        }
        Err(_) => {
            return validated_statements
                .iter()
                .map(|r| match r {
                    Err(ge) => StatementOutcome::Error(ErrorEnvelope { error: ge.clone() }),
                    Ok(_) => timeout_outcome("Timed out while connecting to database"),
                })
                .collect();
        }
    };

    let mut outcomes = Vec::with_capacity(validated_statements.len());
    let mut connection_broken = false;

    for item in validated_statements {
        match item {
            Err(guard_err) => {
                outcomes.push(StatementOutcome::Error(ErrorEnvelope {
                    error: guard_err.clone(),
                }));
            }
            Ok(sql) => {
                if connection_broken {
                    outcomes.push(timeout_outcome(
                        "Not run: previous statement timed out and closed the SQL Server session",
                    ));
                    continue;
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    outcomes.push(timeout_outcome("Not run: call time limit reached"));
                    continue;
                }
                let (outcome, timed_out) =
                    run_one_statement(&mut client, sql, limits, rem, redactor).await;
                if timed_out {
                    connection_broken = true;
                }
                outcomes.push(outcome);
            }
        }
    }

    outcomes
}

fn build_tiberius_config(
    target: &ParsedTarget,
    tls_hostname: Option<&str>,
    remaining: Duration,
) -> Config {
    let mut config = Config::new();
    config.host(&target.host);
    config.port(target.port);
    if let Some(db) = target.database.as_deref().filter(|s| !s.is_empty()) {
        config.database(db);
    }
    if let Some(inst) = target.instance_name.as_deref().filter(|s| !s.is_empty()) {
        config.instance_name(inst);
    }
    config.application_name("dbeaver-mcp-rs");
    // Layer 3a: TDS ApplicationIntent=ReadOnly (automatically routes to read-only replicas when AG configured).
    config.readonly(true);
    config.authentication(AuthMethod::sql_server(&target.username, &target.password));

    let enc = if target.encrypt_strict {
        EncryptionLevel::Strict
    } else {
        match target.ssl {
            SslPreference::Disable => EncryptionLevel::Off,
            SslPreference::Prefer => EncryptionLevel::On,
            SslPreference::Require | SslPreference::VerifyCa | SslPreference::VerifyFull => {
                EncryptionLevel::Required
            }
        }
    };
    config.encryption(enc);

    if target.trust_server_certificate {
        config.trust_cert();
    } else if let Some(sni) = tls_hostname.filter(|s| !s.is_empty()) {
        config.hostname_in_certificate(sni);
    }

    config.handshake_timeout(Some(remaining));
    config.command_timeout(Some(remaining));
    config
}

async fn connect_tiberius(
    config: Config,
    use_sql_browser: bool,
) -> tiberius::Result<Client<Compat<TcpStream>>> {
    let tcp = if use_sql_browser {
        TcpStream::connect_named(&config).await?
    } else {
        let stream = TcpStream::connect(config.get_addr()).await?;
        stream.set_nodelay(true)?;
        stream
    };
    Client::connect(config, tcp.compat_write()).await
}

async fn run_one_statement(
    client: &mut Client<Compat<TcpStream>>,
    sql: &str,
    limits: QueryLimits,
    remaining: Duration,
    redactor: &Redactor,
) -> (StatementOutcome, bool) {
    let exec_future = async {
        // Layer 3b: explicit transaction + server-side row cap (max_rows + 1 to detect truncation cleanly).
        let row_cap = limits.max_rows.saturating_add(1).min(i32::MAX as usize);
        let preamble = format!(
            "SET XACT_ABORT ON; SET TRANSACTION ISOLATION LEVEL READ COMMITTED; SET ROWCOUNT {row_cap}; BEGIN TRANSACTION;"
        );
        let _ = client.simple_query(preamble).await?.into_results().await?;

        let mut stream = client.simple_query(sql).await?;

        let mut columns: Vec<String> = Vec::new();
        let mut rows_out: Vec<Vec<Value>> = Vec::new();
        let mut truncated = false;
        let mut truncated_values: usize = 0;

        while let Some(item) = stream.try_next().await? {
            match item {
                QueryItem::Metadata(meta) => {
                    if columns.is_empty() && meta.result_index() == 0 {
                        columns = meta
                            .columns()
                            .iter()
                            .map(|c| c.name().to_string())
                            .collect();
                    }
                }
                QueryItem::Row(row) => {
                    if row.result_index() != 0 {
                        continue;
                    }
                    if columns.is_empty() {
                        columns = row
                            .columns()
                            .iter()
                            .map(|c| c.name().to_string())
                            .collect();
                    }
                    if rows_out.len() >= limits.max_rows {
                        truncated = true;
                        continue;
                    }
                    let mut decoded = Vec::with_capacity(row.len());
                    for (_col, data) in row.cells() {
                        decoded.push(decode_tiberius_value(
                            data,
                            limits.max_value_length,
                            &mut truncated_values,
                        ));
                    }
                    rows_out.push(decoded);
                }
            }
        }
        drop(stream);

        // Layer 4: unconditionally rollback transaction and reset ROWCOUNT after every statement.
        let _ = client
            .simple_query("IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION; SET ROWCOUNT 0;")
            .await?
            .into_results()
            .await;

        Ok::<RowsResult, TiberiusError>(RowsResult {
            columns,
            rows: rows_out,
            truncated,
            row_limit: limits.max_rows,
            truncated_values: (truncated_values > 0).then_some(truncated_values),
            masked_values: None,
        })
    };

    match tokio::time::timeout(remaining, exec_future).await {
        Ok(Ok(rows)) => (StatementOutcome::Rows(rows), false),
        Ok(Err(e)) => {
            // Attempt clean rollback + rowcount reset if connection is still healthy
            let _ = tokio::time::timeout(Duration::from_secs(2), async {
                if let Ok(s) = client
                    .simple_query("IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION; SET ROWCOUNT 0;")
                    .await
                {
                    let _ = s.into_results().await;
                }
            })
            .await;

            let kind = classify_tiberius_error(&e, false);
            let message = redactor.scrub(&e.to_string());
            (
                StatementOutcome::Error(ErrorEnvelope {
                    error: StatementError {
                        kind,
                        message,
                        rejected_by: None,
                    },
                }),
                false,
            )
        }
        Err(_) => (
            timeout_outcome("Query exceeded call time limit"),
            // Tiberius connections cancelled mid-stream cannot safely be reused.
            true,
        ),
    }
}

fn decode_tiberius_value(data: &ColumnData<'static>, max_len: usize, truncated: &mut usize) -> Value {
    match data {
        ColumnData::U8(v) => v.map(|n| Value::Number(n.into())).unwrap_or(Value::Null),
        ColumnData::I16(v) => v.map(|n| Value::Number(n.into())).unwrap_or(Value::Null),
        ColumnData::I32(v) => v.map(|n| Value::Number(n.into())).unwrap_or(Value::Null),
        ColumnData::I64(v) => v.map(|n| Value::Number(n.into())).unwrap_or(Value::Null),
        ColumnData::F32(v) => match v {
            Some(f) => serde_json::Number::from_f64(*f as f64)
                .map(Value::Number)
                .unwrap_or_else(|| Value::String(f.to_string())),
            None => Value::Null,
        },
        ColumnData::F64(v) => match v {
            Some(f) => serde_json::Number::from_f64(*f)
                .map(Value::Number)
                .unwrap_or_else(|| Value::String(f.to_string())),
            None => Value::Null,
        },
        ColumnData::Bit(v) => v.map(Value::Bool).unwrap_or(Value::Null),
        ColumnData::String(v) => match v {
            Some(s) => truncate_string(s.to_string(), max_len, truncated),
            None => Value::Null,
        },
        ColumnData::Guid(v) => v
            .map(|u| Value::String(u.to_string()))
            .unwrap_or(Value::Null),
        ColumnData::Binary(v) => match v {
            Some(b) => encode_bytes(b.as_ref(), max_len, truncated),
            None => Value::Null,
        },
        ColumnData::Numeric(v) => match v {
            Some(n) => {
                if let Ok(dec) = Decimal::try_from_i128_with_scale(n.value(), u32::from(n.scale())) {
                    decimal_to_json(dec)
                } else {
                    truncate_string(n.to_string(), max_len, truncated)
                }
            }
            None => Value::Null,
        },
        ColumnData::Xml(v) => match v {
            Some(x) => truncate_string(x.to_string(), max_len, truncated),
            None => Value::Null,
        },
        ColumnData::DateTime(_) | ColumnData::SmallDateTime(_) | ColumnData::DateTime2(_) => {
            match NaiveDateTime::from_sql(data) {
                Ok(Some(dt)) => Value::String(dt.format("%Y-%m-%dT%H:%M:%S%.f").to_string()),
                Ok(None) => Value::Null,
                Err(_) => Value::String(format!("{data:?}")),
            }
        }
        ColumnData::Date(_) => match NaiveDate::from_sql(data) {
            Ok(Some(d)) => Value::String(d.format("%Y-%m-%d").to_string()),
            Ok(None) => Value::Null,
            Err(_) => Value::String(format!("{data:?}")),
        },
        ColumnData::Time(_) => match NaiveTime::from_sql(data) {
            Ok(Some(t)) => Value::String(t.format("%H:%M:%S%.f").to_string()),
            Ok(None) => Value::Null,
            Err(_) => Value::String(format!("{data:?}")),
        },
        ColumnData::DateTimeOffset(_) => match DateTime::<Utc>::from_sql(data) {
            Ok(Some(dt)) => Value::String(dt.to_rfc3339()),
            Ok(None) => Value::Null,
            Err(_) => Value::String(format!("{data:?}")),
        },
    }
}

fn classify_tiberius_error(err: &TiberiusError, during_connect: bool) -> ErrorKind {
    match err {
        TiberiusError::Server(token) => match token.code() {
            207 | 208 => ErrorKind::UnknownIdentifier,
            229 | 230 | 262 | 297 | 916 | 18456 => ErrorKind::Permission,
            1222 => ErrorKind::Timeout,
            _ if during_connect => ErrorKind::Connection,
            _ => ErrorKind::Other,
        },
        TiberiusError::Io { kind, .. } => {
            if *kind == std::io::ErrorKind::TimedOut {
                ErrorKind::Timeout
            } else {
                ErrorKind::Connection
            }
        }
        TiberiusError::Tls(_) | TiberiusError::Routing { .. } => ErrorKind::Connection,
        _ if during_connect => ErrorKind::Connection,
        _ => ErrorKind::Other,
    }
}

fn connection_failure_all(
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
