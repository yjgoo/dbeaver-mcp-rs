use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use futures_util::TryStreamExt;
use rust_decimal::Decimal;
use serde_json::Value;
use sqlx::postgres::{PgConnectOptions, PgConnection, PgRow, PgSslMode};
use sqlx::{Column, Connection, Executor, Row, TypeInfo, ValueRef};
use uuid::Uuid;

use crate::db::value::{decimal_to_json, encode_bytes, limit_json_value, truncate_string};
use crate::db::{
    ErrorEnvelope, ErrorKind, QueryLimits, RowsResult, StatementError, StatementOutcome,
};
use crate::dbeaver::url::{ParsedTarget, SslPreference};
use crate::redact::Redactor;

pub async fn execute_batch(
    target: &ParsedTarget,
    redactor: &Redactor,
    validated_statements: &[Result<String, StatementError>],
    limits: QueryLimits,
    deadline: Instant,
) -> Vec<StatementOutcome> {
    // If every statement was already rejected by the guards, don't open a DB connection at all.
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

    let opts = build_connect_options(target);
    let conn_result = tokio::time::timeout(remaining, PgConnection::connect_with(&opts)).await;

    let mut conn = match conn_result {
        Ok(Ok(c)) => c,
        Ok(Err(e)) => {
            let msg = redactor.scrub(&format!("Connection failed: {e}"));
            return validated_statements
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
                .collect();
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

fn build_connect_options(target: &ParsedTarget) -> PgConnectOptions {
    let mut opts = PgConnectOptions::new()
        .host(&target.host)
        .port(target.port)
        .username(&target.username)
        .password(&target.password)
        .ssl_mode(map_ssl(target.ssl))
        .statement_cache_capacity(0);

    if let Some(db) = &target.database {
        if !db.is_empty() {
            opts = opts.database(db);
        }
    }

    // Layer 3: reinforce read-only mode at session startup.
    let mut pg_options = vec![("default_transaction_read_only", "on".to_string())];
    if let Some(schema) = &target.current_schema {
        if schema
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | ',' | '"' | '$' | ' '))
        {
            pg_options.push(("search_path", schema.clone()));
        }
    }
    opts = opts.options(pg_options);
    opts
}

fn map_ssl(pref: SslPreference) -> PgSslMode {
    match pref {
        SslPreference::Disable => PgSslMode::Disable,
        SslPreference::Prefer => PgSslMode::Prefer,
        SslPreference::Require => PgSslMode::Require,
        SslPreference::VerifyCa => PgSslMode::VerifyCa,
        SslPreference::VerifyFull => PgSslMode::VerifyFull,
    }
}

async fn run_one_statement(
    conn: &mut PgConnection,
    sql: &str,
    limits: QueryLimits,
    remaining: Duration,
    redactor: &Redactor,
) -> StatementOutcome {
    let exec_future = async {
        // Layer 3: explicit read-only transaction + local statement_timeout
        conn.execute(sqlx::raw_sql("BEGIN TRANSACTION READ ONLY"))
            .await?;
        let timeout_ms = remaining.as_millis().clamp(1, u32::MAX as u128);
        let timeout_sql = format!("SET LOCAL statement_timeout = {timeout_ms}");
        conn.execute(sqlx::raw_sql(&timeout_sql)).await?;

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
                rows_out.push(decode_pg_row(
                    &row,
                    limits.max_value_length,
                    &mut truncated_values,
                ));
            }
        }

        // Layer 4: always rollback after every statement.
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
            let kind = classify_pg_error(&e);
            let message = redactor.scrub(&format_sqlx_error(&e));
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

fn decode_pg_row(row: &PgRow, max_value_len: usize, truncated_values: &mut usize) -> Vec<Value> {
    let col_count = row.columns().len();
    let mut values = Vec::with_capacity(col_count);

    for i in 0..col_count {
        let val = decode_pg_cell(row, i, max_value_len, truncated_values);
        values.push(val);
    }

    values
}

fn decode_pg_cell(
    row: &PgRow,
    i: usize,
    max_len: usize,
    truncated: &mut usize,
) -> Value {
    let Ok(raw) = row.try_get_raw(i) else {
        return Value::Null;
    };
    if raw.is_null() {
        return Value::Null;
    }

    let type_name = row.column(i).type_info().name();
    match type_name {
        "BOOL" => row
            .try_get::<bool, _>(i)
            .map(Value::Bool)
            .unwrap_or(Value::Null),
        "INT2" => row
            .try_get::<i16, _>(i)
            .map(|v| Value::Number(v.into()))
            .unwrap_or(Value::Null),
        "INT4" => row
            .try_get::<i32, _>(i)
            .map(|v| Value::Number(v.into()))
            .unwrap_or(Value::Null),
        "INT8" => row
            .try_get::<i64, _>(i)
            .map(|v| Value::Number(v.into()))
            .unwrap_or(Value::Null),
        "OID" => row
            .try_get::<sqlx::postgres::types::Oid, _>(i)
            .map(|v| Value::Number(v.0.into()))
            .unwrap_or(Value::Null),
        "FLOAT4" => row
            .try_get::<f32, _>(i)
            .ok()
            .and_then(|v| serde_json::Number::from_f64(f64::from(v)))
            .map(Value::Number)
            .unwrap_or_else(|| {
                row.try_get::<f32, _>(i)
                    .map(|v| Value::String(v.to_string()))
                    .unwrap_or(Value::Null)
            }),
        "FLOAT8" => row
            .try_get::<f64, _>(i)
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| {
                row.try_get::<f64, _>(i)
                    .map(|v| Value::String(v.to_string()))
                    .unwrap_or(Value::Null)
            }),
        "NUMERIC" => row
            .try_get::<Decimal, _>(i)
            .map(decimal_to_json)
            .unwrap_or_else(|_| fallback_raw_value(row, i, max_len, truncated)),
        "JSON" | "JSONB" => row
            .try_get::<Value, _>(i)
            .map(|v| limit_json_value(v, max_len, truncated))
            .unwrap_or(Value::Null),
        "UUID" => row
            .try_get::<Uuid, _>(i)
            .map(|u| Value::String(u.to_string()))
            .unwrap_or(Value::Null),
        "DATE" => row
            .try_get::<NaiveDate, _>(i)
            .map(|d| Value::String(d.format("%Y-%m-%d").to_string()))
            .unwrap_or(Value::Null),
        "TIME" => row
            .try_get::<NaiveTime, _>(i)
            .map(|t| Value::String(t.format("%H:%M:%S%.f").to_string()))
            .unwrap_or(Value::Null),
        "TIMESTAMP" => row
            .try_get::<NaiveDateTime, _>(i)
            .map(|dt| Value::String(dt.format("%Y-%m-%dT%H:%M:%S%.f").to_string()))
            .unwrap_or(Value::Null),
        "TIMESTAMPTZ" => row
            .try_get::<DateTime<Utc>, _>(i)
            .map(|dt| Value::String(dt.to_rfc3339()))
            .unwrap_or(Value::Null),
        "BYTEA" => row
            .try_get::<Vec<u8>, _>(i)
            .map(|b| encode_bytes(&b, max_len, truncated))
            .unwrap_or(Value::Null),
        "TEXT" | "VARCHAR" | "BPCHAR" | "CHAR" | "NAME" | "UNKNOWN" | "CITEXT" => row
            .try_get::<String, _>(i)
            .map(|s| truncate_string(s, max_len, truncated))
            .unwrap_or_else(|_| fallback_raw_value(row, i, max_len, truncated)),
        "BOOL[]" => row
            .try_get::<Vec<bool>, _>(i)
            .map(|arr| Value::Array(arr.into_iter().map(Value::Bool).collect()))
            .unwrap_or_else(|_| fallback_raw_value(row, i, max_len, truncated)),
        "INT2[]" => row
            .try_get::<Vec<i16>, _>(i)
            .map(|arr| Value::Array(arr.into_iter().map(|v| Value::Number(v.into())).collect()))
            .unwrap_or_else(|_| fallback_raw_value(row, i, max_len, truncated)),
        "INT4[]" => row
            .try_get::<Vec<i32>, _>(i)
            .map(|arr| Value::Array(arr.into_iter().map(|v| Value::Number(v.into())).collect()))
            .unwrap_or_else(|_| fallback_raw_value(row, i, max_len, truncated)),
        "INT8[]" => row
            .try_get::<Vec<i64>, _>(i)
            .map(|arr| Value::Array(arr.into_iter().map(|v| Value::Number(v.into())).collect()))
            .unwrap_or_else(|_| fallback_raw_value(row, i, max_len, truncated)),
        "TEXT[]" | "VARCHAR[]" => row
            .try_get::<Vec<String>, _>(i)
            .map(|arr| {
                Value::Array(
                    arr.into_iter()
                        .map(|s| truncate_string(s, max_len, truncated))
                        .collect(),
                )
            })
            .unwrap_or_else(|_| fallback_raw_value(row, i, max_len, truncated)),
        "UUID[]" => row
            .try_get::<Vec<Uuid>, _>(i)
            .map(|arr| {
                Value::Array(
                    arr.into_iter()
                        .map(|u| Value::String(u.to_string()))
                        .collect(),
                )
            })
            .unwrap_or_else(|_| fallback_raw_value(row, i, max_len, truncated)),
        _ => fallback_raw_value(row, i, max_len, truncated),
    }
}

fn fallback_raw_value(
    row: &PgRow,
    i: usize,
    max_len: usize,
    truncated: &mut usize,
) -> Value {
    if let Ok(s) = row.try_get::<String, _>(i) {
        return truncate_string(s, max_len, truncated);
    }
    if let Ok(raw) = row.try_get_raw(i) {
        if let Ok(s) = raw.as_str() {
            return truncate_string(s.to_string(), max_len, truncated);
        }
        if let Ok(bytes) = raw.as_bytes() {
            if let Ok(s) = std::str::from_utf8(bytes) {
                if !s.bytes().any(|b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) {
                    return truncate_string(s.to_string(), max_len, truncated);
                }
            }
            return encode_bytes(bytes, max_len, truncated);
        }
    }
    Value::Null
}

fn classify_pg_error(err: &sqlx::Error) -> ErrorKind {
    if let sqlx::Error::Database(db_err) = err {
        if let Some(code) = db_err.code() {
            return match code.as_ref() {
                "42P01" | "42703" => ErrorKind::UnknownIdentifier,
                "42501" => ErrorKind::Permission,
                "57014" => ErrorKind::Timeout,
                _ => ErrorKind::Other,
            };
        }
    }
    match err {
        sqlx::Error::Io(_) | sqlx::Error::Tls(_) | sqlx::Error::PoolTimedOut => {
            ErrorKind::Connection
        }
        _ => ErrorKind::Other,
    }
}

fn format_sqlx_error(err: &sqlx::Error) -> String {
    match err {
        sqlx::Error::Database(db_err) => db_err.message().to_string(),
        other => other.to_string(),
    }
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
