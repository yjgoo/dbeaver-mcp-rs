use std::time::{Duration, Instant};

use chrono::{DateTime, NaiveDate, NaiveDateTime, NaiveTime, Utc};
use futures_util::TryStreamExt;
use rust_decimal::Decimal;
use serde_json::Value;
use sqlx::mysql::{MySqlConnectOptions, MySqlConnection, MySqlRow, MySqlSslMode};
use sqlx::{Column, Connection, Executor, Row, TypeInfo, ValueRef};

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
    let conn_result = tokio::time::timeout(remaining, MySqlConnection::connect_with(&opts)).await;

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

    // Layer 3: reinforce session-level read-only mode.
    let rem_init = deadline.saturating_duration_since(Instant::now());
    let session_ro = tokio::time::timeout(
        rem_init,
        conn.execute(sqlx::raw_sql("SET SESSION TRANSACTION READ ONLY")),
    )
    .await;
    let session_ro_enforced = matches!(session_ro, Ok(Ok(_)));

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
                let outcome =
                    run_one_statement(&mut conn, sql, limits, rem, redactor, session_ro_enforced)
                        .await;
                outcomes.push(outcome);
            }
        }
    }

    let _ = conn.close().await;
    outcomes
}

fn build_connect_options(target: &ParsedTarget) -> MySqlConnectOptions {
    let mut opts = MySqlConnectOptions::new()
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

    opts
}

fn map_ssl(pref: SslPreference) -> MySqlSslMode {
    match pref {
        SslPreference::Disable => MySqlSslMode::Disabled,
        SslPreference::Prefer => MySqlSslMode::Preferred,
        SslPreference::Require => MySqlSslMode::Required,
        SslPreference::VerifyCa => MySqlSslMode::VerifyCa,
        SslPreference::VerifyFull => MySqlSslMode::VerifyIdentity,
    }
}

/// MySQL commands such as SHOW / DESCRIBE / EXPLAIN often fail in binary prepared protocol (ER_UNSUPPORTED_PS 1295),
/// so we execute them using the text protocol (safe because Layer 1 & Layer 2 already enforce single read-only statement).
fn prefers_text_protocol(sql: &str) -> bool {
    let upper = sql.trim_start().to_ascii_uppercase();
    upper.starts_with("SHOW")
        || upper.starts_with("DESCRIBE")
        || upper.starts_with("DESC ")
        || upper.starts_with("EXPLAIN")
}

async fn run_one_statement(
    conn: &mut MySqlConnection,
    sql: &str,
    limits: QueryLimits,
    remaining: Duration,
    redactor: &Redactor,
    session_ro_enforced: bool,
) -> StatementOutcome {
    let exec_future = async {
        // Best-effort server-side execution timeout (supported on MySQL 5.7.8+); client timeout always applies too.
        let timeout_ms = remaining.as_millis().clamp(1, u32::MAX as u128);
        let _ = conn
            .execute(sqlx::raw_sql(&format!(
                "SET SESSION max_execution_time = {timeout_ms}"
            )))
            .await;

        // Layer 3: start explicit read-only transaction.
        let start_ro = conn
            .execute(sqlx::raw_sql("START TRANSACTION READ ONLY"))
            .await;
        if let Err(e) = start_ro {
            if !session_ro_enforced {
                return Err(e);
            }
        }

        let result = if prefers_text_protocol(sql) {
            fetch_mysql_rows_text(conn, sql, limits).await
        } else {
            match fetch_mysql_rows_prepared(conn, sql, limits).await {
                Err(e) if is_unsupported_prepared_stmt(&e) => {
                    fetch_mysql_rows_text(conn, sql, limits).await
                }
                other => other,
            }
        };

        // Layer 4: always rollback after every statement.
        let _ = conn.execute(sqlx::raw_sql("ROLLBACK")).await;
        result
    };

    match tokio::time::timeout(remaining, exec_future).await {
        Ok(Ok(rows)) => StatementOutcome::Rows(rows),
        Ok(Err(e)) => {
            let _ = conn.execute(sqlx::raw_sql("ROLLBACK")).await;
            let kind = classify_mysql_error(&e);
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

async fn fetch_mysql_rows_prepared(
    conn: &mut MySqlConnection,
    sql: &str,
    limits: QueryLimits,
) -> Result<RowsResult, sqlx::Error> {
    let mut columns: Vec<String> = Vec::new();
    let mut rows_out: Vec<Vec<Value>> = Vec::new();
    let mut truncated = false;
    let mut truncated_values: usize = 0;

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
        rows_out.push(decode_mysql_row(
            &row,
            limits.max_value_length,
            &mut truncated_values,
        ));
    }

    Ok(RowsResult {
        columns,
        rows: rows_out,
        truncated,
        row_limit: limits.max_rows,
        truncated_values: (truncated_values > 0).then_some(truncated_values),
        masked_values: None,
    })
}

async fn fetch_mysql_rows_text(
    conn: &mut MySqlConnection,
    sql: &str,
    limits: QueryLimits,
) -> Result<RowsResult, sqlx::Error> {
    let mut columns: Vec<String> = Vec::new();
    let mut rows_out: Vec<Vec<Value>> = Vec::new();
    let mut truncated = false;
    let mut truncated_values: usize = 0;

    let mut stream = sqlx::raw_sql(sql).fetch(&mut *conn);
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
        rows_out.push(decode_mysql_row(
            &row,
            limits.max_value_length,
            &mut truncated_values,
        ));
    }

    Ok(RowsResult {
        columns,
        rows: rows_out,
        truncated,
        row_limit: limits.max_rows,
        truncated_values: (truncated_values > 0).then_some(truncated_values),
        masked_values: None,
    })
}

fn is_unsupported_prepared_stmt(err: &sqlx::Error) -> bool {
    if let sqlx::Error::Database(db_err) = err {
        if db_err.code().as_deref() == Some("1295") {
            return true;
        }
    }
    false
}

fn decode_mysql_row(
    row: &MySqlRow,
    max_value_len: usize,
    truncated_values: &mut usize,
) -> Vec<Value> {
    let col_count = row.columns().len();
    let mut values = Vec::with_capacity(col_count);
    for i in 0..col_count {
        values.push(decode_mysql_cell(row, i, max_value_len, truncated_values));
    }
    values
}

fn decode_mysql_cell(
    row: &MySqlRow,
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
        "BOOLEAN" => row
            .try_get::<bool, _>(i)
            .map(Value::Bool)
            .unwrap_or(Value::Null),
        "TINYINT" | "SMALLINT" | "INT" | "MEDIUMINT" | "BIGINT" => row
            .try_get::<i64, _>(i)
            .map(|v| Value::Number(v.into()))
            .unwrap_or_else(|_| fallback_mysql_value(row, i, max_len, truncated)),
        "TINYINT UNSIGNED"
        | "SMALLINT UNSIGNED"
        | "INT UNSIGNED"
        | "MEDIUMINT UNSIGNED"
        | "BIGINT UNSIGNED"
        | "YEAR" => row
            .try_get::<u64, _>(i)
            .map(|v| Value::Number(v.into()))
            .unwrap_or_else(|_| fallback_mysql_value(row, i, max_len, truncated)),
        "FLOAT" | "DOUBLE" => row
            .try_get::<f64, _>(i)
            .ok()
            .and_then(serde_json::Number::from_f64)
            .map(Value::Number)
            .unwrap_or_else(|| fallback_mysql_value(row, i, max_len, truncated)),
        "DECIMAL" => row
            .try_get::<Decimal, _>(i)
            .map(decimal_to_json)
            .unwrap_or_else(|_| fallback_mysql_value(row, i, max_len, truncated)),
        "JSON" => row
            .try_get::<Value, _>(i)
            .map(|v| limit_json_value(v, max_len, truncated))
            .unwrap_or_else(|_| fallback_mysql_value(row, i, max_len, truncated)),
        "DATE" => row
            .try_get::<NaiveDate, _>(i)
            .map(|d| Value::String(d.format("%Y-%m-%d").to_string()))
            .unwrap_or_else(|_| fallback_mysql_value(row, i, max_len, truncated)),
        "TIME" => row
            .try_get::<NaiveTime, _>(i)
            .map(|t| Value::String(t.format("%H:%M:%S%.f").to_string()))
            .unwrap_or_else(|_| fallback_mysql_value(row, i, max_len, truncated)),
        "DATETIME" => row
            .try_get::<NaiveDateTime, _>(i)
            .map(|dt| Value::String(dt.format("%Y-%m-%dT%H:%M:%S%.f").to_string()))
            .unwrap_or_else(|_| fallback_mysql_value(row, i, max_len, truncated)),
        "TIMESTAMP" => row
            .try_get::<DateTime<Utc>, _>(i)
            .map(|dt| Value::String(dt.to_rfc3339()))
            .or_else(|_| {
                row.try_get::<NaiveDateTime, _>(i)
                    .map(|dt| Value::String(dt.format("%Y-%m-%dT%H:%M:%S%.f").to_string()))
            })
            .unwrap_or_else(|_| fallback_mysql_value(row, i, max_len, truncated)),
        "BINARY" | "VARBINARY" | "BLOB" | "TINYBLOB" | "MEDIUMBLOB" | "LONGBLOB" | "BIT" => row
            .try_get::<Vec<u8>, _>(i)
            .map(|b| encode_bytes(&b, max_len, truncated))
            .unwrap_or(Value::Null),
        "CHAR" | "VARCHAR" | "TEXT" | "TINYTEXT" | "MEDIUMTEXT" | "LONGTEXT" | "ENUM" | "SET" => {
            row.try_get::<String, _>(i)
                .map(|s| truncate_string(s, max_len, truncated))
                .unwrap_or_else(|_| fallback_mysql_value(row, i, max_len, truncated))
        }
        _ => fallback_mysql_value(row, i, max_len, truncated),
    }
}

fn fallback_mysql_value(
    row: &MySqlRow,
    i: usize,
    max_len: usize,
    truncated: &mut usize,
) -> Value {
    if let Ok(s) = row.try_get::<String, _>(i) {
        return truncate_string(s, max_len, truncated);
    }
    if let Ok(bytes) = row.try_get::<Vec<u8>, _>(i) {
        if let Ok(s) = std::str::from_utf8(&bytes) {
            if !s.bytes().any(|b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) {
                return truncate_string(s.to_string(), max_len, truncated);
            }
        }
        return encode_bytes(&bytes, max_len, truncated);
    }
    Value::Null
}

fn classify_mysql_error(err: &sqlx::Error) -> ErrorKind {
    if let sqlx::Error::Database(db_err) = err {
        if let Some(code) = db_err.code() {
            return match code.as_ref() {
                "1054" | "1146" | "42S02" | "42S22" => ErrorKind::UnknownIdentifier,
                "1044" | "1142" | "1143" => ErrorKind::Permission,
                "3024" | "1969" => ErrorKind::Timeout,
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
