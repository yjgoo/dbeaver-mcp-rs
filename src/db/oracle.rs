use std::str::FromStr;
use std::time::{Duration, Instant};

use oracle_rs::{Config as OracleConfig, Connection as OracleConnection, Error as OracleError, Value as OracleValue};
use oracle_rs::types::{LobData, LobValue, OracleDate, OracleTimestamp};
use rust_decimal::Decimal;
use serde_json::Value;

use crate::db::value::{decimal_to_json, encode_bytes, limit_json_value, truncate_string};
use crate::db::{
    ErrorEnvelope, ErrorKind, QueryLimits, RowsResult, StatementError, StatementOutcome,
};
use crate::dbeaver::url::{OracleServiceKind, ParsedTarget, SslPreference};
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

    let cfg = match build_oracle_config(target, remaining) {
        Ok(c) => c,
        Err(e) => {
            let msg = redactor.scrub(&format!("Connection configuration failed: {e}"));
            return connection_failure_all(validated_statements, msg);
        }
    };

    let conn_result =
        tokio::time::timeout(remaining, OracleConnection::connect_with_config(cfg)).await;

    let conn = match conn_result {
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
                let outcome = run_one_statement(&conn, sql, limits, rem, redactor).await;
                outcomes.push(outcome);
            }
        }
    }

    let _ = tokio::time::timeout(Duration::from_secs(2), conn.close()).await;
    outcomes
}

fn build_oracle_config(
    target: &ParsedTarget,
    connect_timeout: Duration,
) -> oracle_rs::Result<OracleConfig> {
    let service = target.database.as_deref().unwrap_or("");
    let mut cfg = match target.oracle_service_kind {
        Some(OracleServiceKind::Sid) => OracleConfig::with_sid(
            &target.host,
            target.port,
            service,
            &target.username,
            &target.password,
        ),
        _ => OracleConfig::new(
            &target.host,
            target.port,
            service,
            &target.username,
            &target.password,
        ),
    };

    cfg = cfg
        .connect_timeout(connect_timeout)
        .with_statement_cache_size(0);

    if matches!(
        target.ssl,
        SslPreference::Require | SslPreference::VerifyCa | SslPreference::VerifyFull
    ) {
        cfg = cfg.with_tls()?;
    }

    Ok(cfg)
}

async fn run_one_statement(
    conn: &OracleConnection,
    sql: &str,
    limits: QueryLimits,
    remaining: Duration,
    redactor: &Redactor,
) -> StatementOutcome {
    let exec_future = async {
        // Layer 3: Oracle requires an explicit SET TRANSACTION READ ONLY on each statement transaction.
        let _ = conn.rollback().await;
        conn.execute("SET TRANSACTION READ ONLY", &[]).await?;

        let first_batch = conn.query(sql, &[]).await?;
        let col_infos = first_batch.columns;
        let columns: Vec<String> = col_infos.iter().map(|c| c.name.clone()).collect();
        let cursor_id = first_batch.cursor_id;

        let mut rows_out: Vec<Vec<Value>> = Vec::new();
        let mut truncated = false;
        let mut truncated_values: usize = 0;

        let mut current_rows = first_batch.rows;
        let mut has_more = first_batch.has_more_rows;

        loop {
            for row in current_rows {
                if rows_out.len() >= limits.max_rows {
                    truncated = true;
                    break;
                }
                let mut decoded = Vec::with_capacity(row.len());
                for val in row.values() {
                    decoded.push(
                        decode_oracle_value(
                            conn,
                            val,
                            limits.max_value_length,
                            &mut truncated_values,
                        )
                        .await,
                    );
                }
                rows_out.push(decoded);
            }

            if truncated {
                break;
            }
            if !has_more || cursor_id == 0 {
                break;
            }

            let still_needed = limits.max_rows.saturating_sub(rows_out.len());
            if still_needed == 0 {
                // Probe 1 extra row to determine accurately if result set is truncated.
                let probe = conn.fetch_more(cursor_id, &col_infos, 1).await?;
                if !probe.rows.is_empty() || probe.has_more_rows {
                    truncated = true;
                }
                break;
            }

            let fetch_size = (still_needed.min(200) + 1) as u32;
            let next_batch = conn.fetch_more(cursor_id, &col_infos, fetch_size).await?;
            current_rows = next_batch.rows;
            has_more = next_batch.has_more_rows;
            if current_rows.is_empty() && !has_more {
                break;
            }
        }

        // Layer 4: unconditionally rollback after every statement.
        let _ = conn.rollback().await;

        Ok::<RowsResult, OracleError>(RowsResult {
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
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.rollback()).await;
            let kind = classify_oracle_error(&e);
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
            let _ = tokio::time::timeout(Duration::from_secs(2), conn.rollback()).await;
            timeout_outcome("Query exceeded call time limit")
        }
    }
}

async fn decode_oracle_value(
    conn: &OracleConnection,
    val: &OracleValue,
    max_len: usize,
    truncated: &mut usize,
) -> Value {
    match val {
        OracleValue::Null => Value::Null,
        OracleValue::Boolean(b) => Value::Bool(*b),
        OracleValue::Integer(i) => Value::Number((*i).into()),
        OracleValue::Float(f) => serde_json::Number::from_f64(*f)
            .map(Value::Number)
            .unwrap_or_else(|| Value::String(f.to_string())),
        OracleValue::Number(num) => {
            let raw = num.as_str();
            if let Ok(dec) = Decimal::from_str(raw) {
                decimal_to_json(dec)
            } else {
                truncate_string(raw.to_string(), max_len, truncated)
            }
        }
        OracleValue::String(s) => truncate_string(s.clone(), max_len, truncated),
        OracleValue::Bytes(b) => encode_bytes(b, max_len, truncated),
        OracleValue::Date(d) => Value::String(format_oracle_date(d)),
        OracleValue::Timestamp(ts) => Value::String(format_oracle_timestamp(ts)),
        OracleValue::RowId(r) => r.to_string().map(Value::String).unwrap_or(Value::Null),
        OracleValue::Json(j) => limit_json_value(j.clone(), max_len, truncated),
        OracleValue::Lob(lob) => decode_oracle_lob(conn, lob, max_len, truncated).await,
        OracleValue::Vector(v) => truncate_string(format!("{v:?}"), max_len, truncated),
        OracleValue::Collection(c) => truncate_string(format!("{c:?}"), max_len, truncated),
        OracleValue::Cursor(_) => Value::String("[REF CURSOR]".to_string()),
    }
}

async fn decode_oracle_lob(
    conn: &OracleConnection,
    lob: &LobValue,
    max_len: usize,
    truncated: &mut usize,
) -> Value {
    match lob {
        LobValue::Null => Value::Null,
        LobValue::Empty => Value::String(String::new()),
        LobValue::Inline(bytes) => {
            if let Ok(s) = std::str::from_utf8(bytes) {
                if !s.bytes().any(|b| b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t')) {
                    return truncate_string(s.to_string(), max_len, truncated);
                }
            }
            encode_bytes(bytes, max_len, truncated)
        }
        LobValue::Locator(locator) => {
            // Bounded LOB read: read at most `max_len + 1` units so huge LOBs never OOM the server.
            let amount = (max_len as u64).saturating_add(1);
            match conn.read_lob_range(locator, 1, amount).await {
                Ok(LobData::String(s)) => truncate_string(s, max_len, truncated),
                Ok(LobData::Bytes(b)) => encode_bytes(&b, max_len, truncated),
                Err(_) => Value::String("[UNREADABLE LOB]".to_string()),
            }
        }
    }
}

fn format_oracle_date(d: &OracleDate) -> String {
    if d.hour == 0 && d.minute == 0 && d.second == 0 {
        format!("{:04}-{:02}-{:02}", d.year, d.month, d.day)
    } else {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            d.year, d.month, d.day, d.hour, d.minute, d.second
        )
    }
}

fn format_oracle_timestamp(ts: &OracleTimestamp) -> String {
    let base = if ts.microsecond > 0 {
        let frac = format!("{:06}", ts.microsecond);
        let trimmed = frac.trim_end_matches('0');
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{}",
            ts.year, ts.month, ts.day, ts.hour, ts.minute, ts.second, trimmed
        )
    } else {
        format!(
            "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}",
            ts.year, ts.month, ts.day, ts.hour, ts.minute, ts.second
        )
    };

    if ts.has_timezone() {
        let sign = if ts.tz_hour_offset < 0 || ts.tz_minute_offset < 0 {
            '-'
        } else {
            '+'
        };
        format!(
            "{base}{sign}{:02}:{:02}",
            ts.tz_hour_offset.unsigned_abs(),
            ts.tz_minute_offset.unsigned_abs()
        )
    } else {
        base
    }
}

fn classify_oracle_error(err: &OracleError) -> ErrorKind {
    match err {
        OracleError::OracleError { code, .. } | OracleError::ServerError { code, .. } => {
            match *code {
                942 | 904 => ErrorKind::UnknownIdentifier,
                1031 => ErrorKind::Permission,
                1013 => ErrorKind::Timeout,
                _ => ErrorKind::Other,
            }
        }
        OracleError::ConnectionRefused { .. }
        | OracleError::ConnectionClosed
        | OracleError::ConnectionClosedByServer(_)
        | OracleError::ConnectionNotReady
        | OracleError::Io(_) => ErrorKind::Connection,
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
