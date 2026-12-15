use std::collections::HashSet;
use std::ops::ControlFlow;

use sqlparser::ast::{
    Expr, Query, Select, SetExpr, Statement, TableFactor, Visit, Visitor,
};
use sqlparser::dialect::{
    Dialect, GenericDialect, MsSqlDialect, MySqlDialect, PostgreSqlDialect, SQLiteDialect,
};
use sqlparser::parser::Parser;

use crate::dbeaver::workspace::DbType;
use crate::guard::dialects::forbidden_functions;
use crate::guard::{GuardLayer, GuardRejection};

/// Layer 2: AST Syntax guard using `sqlparser`.
///
/// Verifies that the parsed SQL is a single strictly read-only statement with:
/// - No DML/DDL/transaction/session/administrative statements
/// - No data-modifying CTEs
/// - No locking clauses (`FOR UPDATE`, `FOR SHARE`, `LOCK IN SHARE MODE`, etc.)
/// - No `SELECT ... INTO` / `INTO OUTFILE` / `INTO DUMPFILE`
/// - No forbidden side-effect / filesystem / network / lock functions
/// - No sequence advancement (`NEXTVAL` / `NEXT VALUE FOR`)
pub fn check_syntax(
    cleaned_sql: &str,
    db_type: DbType,
    extra_forbidden: &[String],
) -> Result<(), GuardRejection> {
    let dialect: Box<dyn Dialect> = match db_type {
        DbType::Postgresql => Box::new(PostgreSqlDialect {}),
        DbType::Mysql => Box::new(MySqlDialect {}),
        DbType::Oracle => Box::new(GenericDialect {}),
        DbType::SqlServer => Box::new(MsSqlDialect {}),
        DbType::Sqlite => Box::new(SQLiteDialect {}),
        DbType::Jdbc => Box::new(GenericDialect {}),
        DbType::Unsupported => {
            return Err(reject("unsupported database dialect"));
        }
    };

    let statements = Parser::parse_sql(dialect.as_ref(), cleaned_sql)
        .map_err(|e| reject(format!("could not parse statement: {e}")))?;

    if statements.len() != 1 {
        return Err(reject(format!(
            "exactly one statement is allowed; found {}",
            statements.len()
        )));
    }

    let stmt = &statements[0];
    validate_top_level_statement(stmt, db_type)?;

    let mut inspector = ReadOnlyInspector {
        db_type,
        forbidden: forbidden_functions(db_type),
        extra_forbidden,
        violations: Vec::new(),
    };
    let _ = stmt.visit(&mut inspector);

    if !inspector.violations.is_empty() {
        // Deduplicate while preserving order
        let mut seen = HashSet::new();
        let unique: Vec<String> = inspector
            .violations
            .into_iter()
            .filter(|v| seen.insert(v.clone()))
            .collect();
        return Err(reject(unique.join("; ")));
    }

    Ok(())
}

fn validate_top_level_statement(stmt: &Statement, db_type: DbType) -> Result<(), GuardRejection> {
    match stmt {
        Statement::Query(_) => Ok(()),
        Statement::Explain { statement, .. } => match statement.as_ref() {
            Statement::Query(_) => Ok(()),
            other => Err(reject(format!(
                "EXPLAIN of non-query statement ({}) is not allowed",
                statement_kind_name(other)
            ))),
        },
        Statement::ExplainTable { .. } => Ok(()),
        Statement::ShowTables { .. }
        | Statement::ShowColumns { .. }
        | Statement::ShowCreate { .. }
        | Statement::ShowDatabases { .. }
        | Statement::ShowSchemas { .. }
        | Statement::ShowViews { .. }
        | Statement::ShowCollation { .. } => Ok(()),
        // MySQL SHOW INDEX / SHOW KEYS parses as ShowStatement or ShowTables in some versions;
        // explicitly forbid SHOW VARIABLES / SHOW GRANTS / SHOW PROCESSLIST for privacy.
        Statement::ShowStatus { .. } if db_type == DbType::Mysql => Ok(()),
        other => Err(reject(format!(
            "statement type '{}' is not allowed",
            statement_kind_name(other)
        ))),
    }
}

fn statement_kind_name(stmt: &Statement) -> &'static str {
    match stmt {
        Statement::Query(_) => "SELECT/QUERY",
        Statement::Insert(_) => "INSERT",
        Statement::Update { .. } => "UPDATE",
        Statement::Delete(_) => "DELETE",
        Statement::Merge { .. } => "MERGE",
        Statement::CreateTable(_) => "CREATE TABLE",
        Statement::CreateView { .. } => "CREATE VIEW",
        Statement::CreateIndex(_) => "CREATE INDEX",
        Statement::CreateDatabase { .. } => "CREATE DATABASE",
        Statement::CreateSchema { .. } => "CREATE SCHEMA",
        Statement::CreateFunction(_) => "CREATE FUNCTION",
        Statement::AlterTable { .. } => "ALTER TABLE",
        Statement::Drop { .. } => "DROP",
        Statement::Truncate { .. } => "TRUNCATE",
        Statement::Grant { .. } => "GRANT",
        Statement::Revoke { .. } => "REVOKE",
        Statement::SetVariable { .. }
        | Statement::SetTimeZone { .. }
        | Statement::SetTransaction { .. } => "SET",
        Statement::StartTransaction { .. } => "START TRANSACTION",
        Statement::Commit { .. } => "COMMIT",
        Statement::Rollback { .. } => "ROLLBACK",
        Statement::Call(_) => "CALL",
        Statement::Execute { .. } => "EXECUTE",
        Statement::Prepare { .. } => "PREPARE",
        Statement::Copy { .. } => "COPY",
        Statement::LoadData { .. } => "LOAD DATA",
        Statement::LockTables { .. } => "LOCK TABLES",
        Statement::UnlockTables => "UNLOCK TABLES",
        Statement::ShowVariable { .. } | Statement::ShowVariables { .. } => "SHOW VARIABLES",
        _ => "DISALLOWED_STATEMENT",
    }
}

struct ReadOnlyInspector<'a> {
    db_type: DbType,
    forbidden: &'static HashSet<&'static str>,
    extra_forbidden: &'a [String],
    violations: Vec<String>,
}

impl<'a> ReadOnlyInspector<'a> {
    fn check_select(&mut self, select: &Select) {
        if select.into.is_some() {
            self.violations
                .push("SELECT ... INTO is not allowed".to_string());
        }
    }

    fn check_set_expr(&mut self, set_expr: &SetExpr) {
        match set_expr {
            SetExpr::Select(select) => self.check_select(select),
            SetExpr::Insert(_) => self
                .violations
                .push("data-modifying INSERT inside query/CTE is not allowed".to_string()),
            SetExpr::Update(_) => self
                .violations
                .push("data-modifying UPDATE inside query/CTE is not allowed".to_string()),
            SetExpr::Query(q) => {
                if !q.locks.is_empty() {
                    self.violations
                        .push("locking clauses (FOR UPDATE / FOR SHARE) are not allowed".to_string());
                }
            }
            SetExpr::SetOperation { left, right, .. } => {
                self.check_set_expr(left);
                self.check_set_expr(right);
            }
            SetExpr::Values(_) | SetExpr::Table(_) => {}
        }
    }

    fn check_function_name(&mut self, raw_segments: &[String], only_package_members: bool) {
        let called: Vec<String> = raw_segments
            .iter()
            .map(|s| {
                s.trim_matches(|c| matches!(c, '"' | '`' | '\'' | '[' | ']'))
                    .to_ascii_lowercase()
            })
            .filter(|s| !s.is_empty())
            .collect();
        if called.is_empty() {
            return;
        }

        // SQL Server prefix guard for extended/OLE procedures
        if self.db_type == DbType::SqlServer && !only_package_members {
            if let Some(last) = called.last() {
                if last.starts_with("xp_") || last.starts_with("sp_oa") {
                    self.violations
                        .push(format!("function '{}' is not allowed", called.join(".")));
                    return;
                }
            }
        }

        let matches_entry = |entry: &str| -> bool {
            let forbidden_segs: Vec<&str> = entry.split('.').collect();
            if only_package_members && forbidden_segs.len() < 2 {
                return false;
            }
            if called.len() >= forbidden_segs.len() {
                let tail = &called[called.len() - forbidden_segs.len()..];
                if tail
                    .iter()
                    .zip(forbidden_segs.iter())
                    .all(|(a, b)| a == b)
                {
                    return true;
                }
            }
            false
        };

        for &entry in self.forbidden {
            if matches_entry(entry) {
                self.violations
                    .push(format!("function '{}' is not allowed", called.join(".")));
                return;
            }
        }
        for entry in self.extra_forbidden {
            let lower = entry.to_ascii_lowercase();
            if matches_entry(&lower) {
                self.violations
                    .push(format!("function '{}' is not allowed", called.join(".")));
                return;
            }
        }
    }

    fn check_table_hints(&mut self, with_hints: &[Expr]) {
        for hint in with_hints {
            let text = hint
                .to_string()
                .trim_matches(|c| matches!(c, '"' | '`' | '[' | ']'))
                .to_ascii_uppercase();
            if matches!(
                text.as_str(),
                "UPDLOCK" | "XLOCK" | "HOLDLOCK" | "TABLOCKX" | "SERIALIZABLE"
            ) {
                self.violations
                    .push(format!("table locking hint '{text}' is not allowed"));
            }
        }
    }
}

impl Visitor for ReadOnlyInspector<'_> {
    type Break = ();

    fn pre_visit_statement(&mut self, stmt: &Statement) -> ControlFlow<Self::Break> {
        match stmt {
            Statement::Insert(_)
            | Statement::Update { .. }
            | Statement::Delete(_)
            | Statement::Merge { .. }
            | Statement::Drop { .. }
            | Statement::AlterTable { .. }
            | Statement::Truncate { .. }
            | Statement::CreateTable(_)
            | Statement::Call(_)
            | Statement::Copy { .. }
            | Statement::LoadData { .. }
            | Statement::SetVariable { .. }
            | Statement::SetTransaction { .. } => {
                self.violations.push(format!(
                    "nested statement '{}' is not allowed",
                    statement_kind_name(stmt)
                ));
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        if !query.locks.is_empty() {
            self.violations
                .push("locking clauses (FOR UPDATE / FOR SHARE) are not allowed".to_string());
        }
        self.check_set_expr(&query.body);
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, table_factor: &TableFactor) -> ControlFlow<Self::Break> {
        match table_factor {
            TableFactor::Table {
                name,
                args,
                with_hints,
                ..
            } => {
                if !with_hints.is_empty() {
                    self.check_table_hints(with_hints);
                }
                if args.is_some() {
                    let segments: Vec<String> = name.0.iter().map(|p| p.to_string()).collect();
                    self.check_function_name(&segments, false);
                }
            }
            TableFactor::Function { name, .. } => {
                let segments: Vec<String> = name.0.iter().map(|p| p.to_string()).collect();
                self.check_function_name(&segments, false);
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        match expr {
            Expr::Function(func) => {
                let segments: Vec<String> = func
                    .name
                    .0
                    .iter()
                    .map(|part| part.to_string())
                    .collect();
                self.check_function_name(&segments, false);
            }
            Expr::BinaryOp { op, .. } if op.to_string() == ":=" => {
                self.violations
                    .push("session variable assignment (:=) is not allowed".to_string());
            }
            Expr::CompoundIdentifier(idents) => {
                if idents.len() >= 2 {
                    for ident in &idents[1..] {
                        let lower = ident.value.to_ascii_lowercase();
                        if lower == "nextval" || lower.starts_with("nextval@") {
                            self.violations
                                .push("sequence pseudo-column NEXTVAL is not allowed".to_string());
                        }
                    }
                    let segments: Vec<String> = idents.iter().map(|i| i.value.clone()).collect();
                    self.check_function_name(&segments, true);
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

fn reject(msg: impl Into<String>) -> GuardRejection {
    GuardRejection {
        layer: GuardLayer::Syntax,
        message: msg.into(),
    }
}
