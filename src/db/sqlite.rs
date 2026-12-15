use std::time::{Duration, Instant};

use futures_util::TryStreamExt;
use serde_json::Value;
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection, SqliteRow};
use sqlx::{Column, Connection, Executor, Row, TypeInfo, ValueRef};

use crate::db::value::{encode_bytes, truncate_string};
use crate::db::{
    ErrorEnvelope, ErrorKind, QueryLimits, RowsResult, StatementError, StatementOutcome,
};
use crate::dbeaver::url::ParsedTarget;
use crate::redact::Redactor;

pub async fn execute_batch(
    target: &ParsedTarget,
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

    let Some(sqlite_path) = target.sqlite_path.as_deref() else {
        return connection_failure_all(
            validated_statements,
            "Invalid SQLite database configuration".to_string(),
        );
    };

    // Layer 3a: Open SQLite file strictly read-only at the OS/libsqlite3 level (`SQLITE_OPEN_READONLY`).
    let opts = SqliteConnectOptions::new()
        .filename(sqlite_path)
        .read_only(true)
        .create_if_missing(false)
        .busy_timeout(remaining);

    let mut conn = match tokio::time::timeout(remaining, SqliteConnection::connect_with(&opts)).await
    {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let msg = redactor.scrub(&format!("Connection failed: {e}"));
            return connection_failure_all(validated_statements, msg);
        }
        Err(_) => {
            return validated_statements
                .iter()
                .map(|r| match r {
                    Err(ge) => StatementOutcome::Error(ErrorEnvelope { error: ge.clone() }),
                    Ok(_) => timeout_outcome("Timed out while opening SQLite database"),
                })
                .collect();
        }
    };

    // Layer 3b: Enforce SQLite `PRAGMA query_only = ON` as extra defense-in-depth.
    let _ = conn.execute(sqlx::raw_sql("PRAGMA query_only = ON")).await;

    let mut outcomes = Vec::with_capacity(validated_statements.len());

    for item in validated_statements {
        match item {
            Err(guard_err) => {
                outcomes.push(StatementOutcome::Error(ErrorEnvelope {
                    error: guard_err.clone(),
                }));
            }
            Ok(sql) => {
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    outcomes.push(timeout_outcome("Not run: call time limit reached"));
                    continue;
                }
                let outcome = run_one_statement(&mut conn, sql, limits, rem, redactor).await;
                outcomes.push(outcome);
            }
        }
    }

    let _ = conn.close().await;
    outcomes
}

async fn run_one_statement(
    conn: &mut SqliteConnection,
    sql: &str,
    limits: QueryLimits,
    remaining: Duration,
    redactor: &Redactor,
) -> StatementOutcome {
    let exec_future = async {
        conn.execute(sqlx::raw_sql("BEGIN")).await?;

        let mut columns: Vec<String> = Vec::new();
        let mut rows_out: Vec<Vec<Value>> = Vec::new();
        let mut truncated = false;
        let mut truncated_values: usize = 0;

        {
            let mut stream = sqlx::query(sql).fetch(&mut *conn);
            while let Some(row) = stream.try_next().await? {
                if columns.is_empty() {
                    columns = row
                        .columns()
                        .iter()
                        .map(|c| c.name().to_string())
                        .collect();
                }
                if rows_out.len() >= limits.max_rows {
                    truncated = true;
                    break;
                }
                let mut decoded = Vec::with_capacity(row.len());
                for idx in 0..row.len() {
                    decoded.push(decode_sqlite_value(
                        &row,
                        idx,
                        limits.max_value_length,
                        &mut truncated_values,
                    ));
                }
                rows_out.push(decoded);
            }
        }

        // Layer 4: unconditionally rollback after every statement.
        let _ = conn.execute(sqlx::raw_sql("ROLLBACK")).await;

        Ok::<RowsResult, sqlx::Error>(RowsResult {
            columns,
            rows: rows_out,
            truncated,
            row_limit: limits.max_rows,
            truncated_values: (truncated_values > 0).then_some(truncated_values),
            masked_values: None,
        })
    };

    match tokio::time::timeout(remaining, exec_future).await {
        Ok(Ok(rows)) => StatementOutcome::Rows(rows),
        Ok(Err(e)) => {
            let _ = conn.execute(sqlx::raw_sql("ROLLBACK")).await;
            let kind = classify_sqlite_error(&e);
            let message = redactor.scrub(&e.to_string());
            StatementOutcome::Error(ErrorEnvelope {
                error: StatementError {
                    kind,
                    message,
                    rejected_by: None,
                },
            })
        }
        Err(_) => {
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                conn.execute(sqlx::raw_sql("ROLLBACK")),
            )
            .await;
            timeout_outcome("Query exceeded call time limit")
        }
    }
}

fn decode_sqlite_value(
    row: &SqliteRow,
    idx: usize,
    max_len: usize,
    truncated: &mut usize,
) -> Value {
    let raw = match row.try_get_raw(idx) {
        Ok(r) => r,
        Err(_) => return Value::Null,
    };
    if raw.is_null() {
        return Value::Null;
    }

    let type_name = raw.type_info().name().to_ascii_uppercase();

    match type_name.as_str() {
        "NULL" => Value::Null,
        "INTEGER" | "INT" | "BIGINT" | "SMALLINT" | "TINYINT" | "MEDIUMINT" => {
            if let Ok(v) = row.try_get::<i64, _>(idx) {
                Value::Number(v.into())
            } else if let Ok(s) = row.try_get::<String, _>(idx) {
                truncate_string(s, max_len, truncated)
            } else {
                Value::Null
            }
        }
        "BOOLEAN" | "BOOL" => {
            if let Ok(b) = row.try_get::<bool, _>(idx) {
                Value::Bool(b)
            } else if let Ok(v) = row.try_get::<i64, _>(idx) {
                Value::Number(v.into())
            } else {
                Value::Null
            }
        }
        "REAL" | "FLOAT" | "DOUBLE" | "NUMERIC" | "DECIMAL" => {
            if let Ok(v) = row.try_get::<f64, _>(idx) {
                serde_json::Number::from_f64(v)
                    .map(Value::Number)
                    .unwrap_or_else(|| Value::String(v.to_string()))
            } else if let Ok(v) = row.try_get::<i64, _>(idx) {
                Value::Number(v.into())
            } else if let Ok(s) = row.try_get::<String, _>(idx) {
                truncate_string(s, max_len, truncated)
            } else {
                Value::Null
            }
        }
        "BLOB" => {
            if let Ok(bytes) = row.try_get::<Vec<u8>, _>(idx) {
                encode_bytes(&bytes, max_len, truncated)
            } else {
                Value::Null
            }
        }
        _ => {
            if let Ok(s) = row.try_get::<String, _>(idx) {
                truncate_string(s, max_len, truncated)
            } else if let Ok(v) = row.try_get::<i64, _>(idx) {
                Value::Number(v.into())
            } else if let Ok(v) = row.try_get::<f64, _>(idx) {
                serde_json::Number::from_f64(v)
                    .map(Value::Number)
                    .unwrap_or_else(|| Value::String(v.to_string()))
            } else if let Ok(bytes) = row.try_get::<Vec<u8>, _>(idx) {
                encode_bytes(&bytes, max_len, truncated)
            } else {
                Value::Null
            }
        }
    }
}

fn classify_sqlite_error(err: &sqlx::Error) -> ErrorKind {
    let lower = err.to_string().to_ascii_lowercase();
    if lower.contains("no such table")
        || lower.contains("no such column")
        || lower.contains("no such function")
    {
        return ErrorKind::UnknownIdentifier;
    }
    if lower.contains("readonly") || lower.contains("not authorized") {
        return ErrorKind::Permission;
    }
    if lower.contains("locked") || lower.contains("busy") || lower.contains("interrupted") {
        return ErrorKind::Timeout;
    }
    match err {
        sqlx::Error::Io(_) | sqlx::Error::PoolTimedOut => ErrorKind::Connection,
        _ => ErrorKind::Other,
    }
}

fn connection_failure_all(
    validated_statements: &[Result<String, StatementError>],
    msg: String,
) -> Vec<StatementOutcome> {
    validated_statements
        .iter()
        .map(|r| match r {
            Err(ge) => StatementOutcome::Error(ErrorEnvelope { error: ge.clone() }),
            Ok(_) => StatementOutcome::Error(ErrorEnvelope {
                error: StatementError {
                    kind: ErrorKind::Connection,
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
