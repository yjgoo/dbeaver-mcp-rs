pub mod mysql;
pub mod postgres;
pub mod value;

use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::Value;

use crate::dbeaver::workspace::{ConnectionAvailability, DbType, ResolvedConnection};
use crate::guard::{GuardLayer, validate_read_only_sql};

#[derive(Debug, Clone, Copy)]
pub struct QueryLimits {
    pub timeout: Duration,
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
pub async fn execute_read_only_batch(
    conn: &ResolvedConnection,
    statements: &[String],
    limits: QueryLimits,
) -> Result<QueryResponse, String> {
    let target = match &conn.availability {
        ConnectionAvailability::Available(t) => t,
        ConnectionAvailability::Unavailable(reason) => {
            return Err(format!(
                "Connection '{}' is unavailable ({:?})",
                conn.display_name, reason
            ));
        }
    };

    // Layer 1 & Layer 2: validate each statement individually before touching the network.
    let validated: Vec<Result<String, StatementError>> = statements
        .iter()
        .map(|sql| {
            validate_read_only_sql(sql, conn.db_type).map_err(|rej| StatementError {
                kind: ErrorKind::Rejected,
                message: conn.redactor.scrub(&rej.message),
                rejected_by: Some(rej.layer),
            })
        })
        .collect();

    let deadline = Instant::now() + limits.timeout;

    let results = match conn.db_type {
        DbType::Postgresql => {
            postgres::execute_batch(target, &conn.redactor, &validated, limits, deadline).await
        }
        DbType::Mysql => {
            mysql::execute_batch(target, &conn.redactor, &validated, limits, deadline).await
        }
        DbType::Unsupported => {
            return Err(format!(
                "Connection '{}' uses an unsupported database type",
                conn.display_name
            ));
        }
    };

    Ok(QueryResponse { results })
}
