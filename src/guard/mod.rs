pub mod dialects;
pub mod lexical;
pub mod syntax;

use serde::Serialize;

use crate::dbeaver::workspace::DbType;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GuardLayer {
    Lexical,
    Syntax,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuardRejection {
    pub layer: GuardLayer,
    pub message: String,
}

/// Run both Layer 1 (Lexical) and Layer 2 (AST Syntax) read-only guards.
/// Returns the sanitized single-statement SQL (without trailing semicolon) on success.
pub fn validate_read_only_sql(sql: &str, db_type: DbType) -> Result<String, GuardRejection> {
    validate_read_only_sql_with_extras(sql, db_type, &[])
}

/// Run Layer 1 (Lexical) and Layer 2 (AST Syntax) read-only guards with additional
/// dialect-specific forbidden functions (e.g. from built-in JDBC defaults or `dialect.json`).
pub fn validate_read_only_sql_with_extras(
    sql: &str,
    db_type: DbType,
    extra_forbidden: &[String],
) -> Result<String, GuardRejection> {
    let lex = lexical::check_and_strip_trailing_semicolon(sql, db_type)?;
    syntax::check_syntax(&lex.parse_sql, db_type, extra_forbidden)?;
    Ok(lex.cleaned_sql)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_valid_read_only_queries() {
        let pg_ok = [
            "SELECT 1",
            "SELECT id, name FROM users WHERE active = true;",
            "WITH recent AS (SELECT * FROM orders LIMIT 10) SELECT * FROM recent",
            "EXPLAIN SELECT * FROM users WHERE id = 1",
            "VALUES (1, 'a'), (2, 'b')",
            "SELECT data #>> '{user,name}' FROM events WHERE note = 'a; DROP TABLE x'",
            "SELECT $$hello; world$$ AS text_val",
            "(SELECT 1) UNION ALL (SELECT 2)",
        ];
        for sql in pg_ok {
            assert!(
                validate_read_only_sql(sql, DbType::Postgresql).is_ok(),
                "PG should allow: {sql}"
            );
        }

        let mysql_ok = [
            "SELECT * FROM orders LIMIT 20;",
            "SHOW TABLES",
            "SHOW DATABASES",
            "SHOW CREATE TABLE orders",
            "DESCRIBE orders",
            "DESC orders",
            "EXPLAIN SELECT * FROM orders WHERE id = 1",
            "SELECT 'escaped \\' quote; not a separator' FROM dual",
            "# mysql comment\nSELECT 1",
        ];
        for sql in mysql_ok {
            assert!(
                validate_read_only_sql(sql, DbType::Mysql).is_ok(),
                "MySQL should allow: {sql}"
            );
        }

        let oracle_ok = [
            "SELECT 1 FROM DUAL",
            "SELECT id, name FROM employees WHERE rownum <= 10;",
            "WITH top_emp AS (SELECT id, name FROM employees) SELECT * FROM top_emp FETCH FIRST 5 ROWS ONLY",
            "SELECT q'[hello; DROP TABLE x]' AS txt FROM DUAL",
        ];
        for sql in oracle_ok {
            assert!(
                validate_read_only_sql(sql, DbType::Oracle).is_ok(),
                "Oracle should allow: {sql}"
            );
        }

        let mssql_ok = [
            "SELECT TOP 10 [Order ID], [Unit;Price] FROM [Order Details] WITH (NOLOCK)",
            "WITH cte AS (SELECT id, name FROM dbo.users) SELECT * FROM cte ORDER BY id OFFSET 0 ROWS FETCH NEXT 5 ROWS ONLY;",
            "SELECT 1 AS ok",
        ];
        for sql in mssql_ok {
            assert!(
                validate_read_only_sql(sql, DbType::SqlServer).is_ok(),
                "SQL Server should allow: {sql}"
            );
        }

        let sqlite_ok = [
            "SELECT id, name FROM users LIMIT 10;",
            "SELECT name FROM sqlite_master WHERE type = 'table'",
            "EXPLAIN QUERY PLAN SELECT * FROM users WHERE id = 1",
        ];
        for sql in sqlite_ok {
            assert!(
                validate_read_only_sql(sql, DbType::Sqlite).is_ok(),
                "SQLite should allow: {sql}"
            );
        }

        let jdbc_ok = [
            "SELECT id, count(*) FROM events GROUP BY id LIMIT 10",
            "SHOW TABLES",
            "DESCRIBE events",
        ];
        for sql in jdbc_ok {
            assert!(
                validate_read_only_sql(sql, DbType::Jdbc).is_ok(),
                "JDBC should allow: {sql}"
            );
        }
    }

    #[test]
    fn blocks_writes_multi_statements_locks_and_forbidden_functions() {
        let pg_bad = [
            ("DELETE FROM users", GuardLayer::Lexical),
            ("INSERT INTO users VALUES (1)", GuardLayer::Lexical),
            ("UPDATE users SET a = 1", GuardLayer::Lexical),
            ("DROP TABLE users", GuardLayer::Lexical),
            ("TRUNCATE TABLE users", GuardLayer::Lexical),
            ("SET default_transaction_read_only = off", GuardLayer::Lexical),
            ("SELECT 1; DROP TABLE users", GuardLayer::Lexical),
            ("SELECT 1; SELECT 2", GuardLayer::Lexical),
            ("SELECT /* /* nested */ */ 1", GuardLayer::Lexical),
            ("SELECT 'unterminated", GuardLayer::Lexical),
            ("SELECT * FROM users FOR UPDATE", GuardLayer::Syntax),
            ("SELECT * FROM users FOR SHARE", GuardLayer::Syntax),
            ("SELECT * INTO new_tbl FROM users", GuardLayer::Syntax),
            (
                "WITH d AS (DELETE FROM users RETURNING *) SELECT * FROM d",
                GuardLayer::Syntax,
            ),
            ("EXPLAIN DELETE FROM users", GuardLayer::Syntax),
            ("SELECT pg_read_file('/etc/passwd')", GuardLayer::Syntax),
            ("SELECT pg_catalog.pg_terminate_backend(123)", GuardLayer::Syntax),
            ("SELECT dblink('host=evil', 'SELECT 1')", GuardLayer::Syntax),
            ("SELECT lo_import('/etc/passwd')", GuardLayer::Syntax),
            ("SELECT set_config('search_path', '', false)", GuardLayer::Syntax),
            ("SELECT current_setting('data_directory')", GuardLayer::Syntax),
            ("SELECT nextval('orders_id_seq')", GuardLayer::Syntax),
            ("SELECT pg_advisory_lock(1)", GuardLayer::Syntax),
            ("SHOW ALL", GuardLayer::Syntax),
        ];
        for (sql, expected_layer) in pg_bad {
            let err = validate_read_only_sql(sql, DbType::Postgresql)
                .expect_err(&format!("PG should reject: {sql}"));
            assert_eq!(err.layer, expected_layer, "wrong layer for '{sql}': {err:?}");
        }

        let mysql_bad = [
            ("/*!50000 DROP TABLE users */ SELECT 1", GuardLayer::Lexical),
            ("SELECT 1; DELETE FROM users", GuardLayer::Lexical),
            ("CALL my_proc()", GuardLayer::Lexical),
            ("SELECT * FROM orders FOR UPDATE", GuardLayer::Syntax),
            ("SELECT * FROM orders LOCK IN SHARE MODE", GuardLayer::Syntax),
            ("SELECT load_file('/etc/passwd')", GuardLayer::Syntax),
            ("SELECT GET_LOCK('a', 10)", GuardLayer::Syntax),
            ("SELECT SLEEP(30)", GuardLayer::Syntax),
            ("SELECT * FROM orders INTO OUTFILE '/tmp/x'", GuardLayer::Syntax),
            ("SELECT * FROM orders INTO DUMPFILE '/tmp/x'", GuardLayer::Syntax),
            ("SELECT @x := 1", GuardLayer::Syntax),
            ("SHOW VARIABLES LIKE '%dir%'", GuardLayer::Syntax),
        ];
        for (sql, expected_layer) in mysql_bad {
            let err = validate_read_only_sql(sql, DbType::Mysql)
                .expect_err(&format!("MySQL should reject: {sql}"));
            assert_eq!(err.layer, expected_layer, "wrong layer for '{sql}': {err:?}");
        }

        let oracle_bad = [
            ("DELETE FROM employees", GuardLayer::Lexical),
            ("BEGIN NULL; END;", GuardLayer::Lexical),
            ("SELECT q'[unterminated FROM DUAL", GuardLayer::Lexical),
            ("SELECT * FROM employees FOR UPDATE", GuardLayer::Syntax),
            ("SELECT my_seq.NEXTVAL FROM DUAL", GuardLayer::Syntax),
            ("SELECT utl_http.request('http://evil.local') FROM DUAL", GuardLayer::Syntax),
            ("SELECT sys.utl_http.request('http://evil.local') FROM DUAL", GuardLayer::Syntax),
            ("SELECT dbms_xmlgen.getxml('SELECT 1 FROM DUAL') FROM DUAL", GuardLayer::Syntax),
            ("SELECT bfilename('DIR', 'secret.txt') FROM DUAL", GuardLayer::Syntax),
            ("SELECT dbms_lock.sleep(30) FROM DUAL", GuardLayer::Syntax),
        ];
        for (sql, expected_layer) in oracle_bad {
            let err = validate_read_only_sql(sql, DbType::Oracle)
                .expect_err(&format!("Oracle should reject: {sql}"));
            assert_eq!(err.layer, expected_layer, "wrong layer for '{sql}': {err:?}");
        }

        let mssql_bad = [
            ("EXEC xp_cmdshell 'whoami'", GuardLayer::Lexical),
            ("EXECUTE sp_configure 'show advanced options', 1", GuardLayer::Lexical),
            ("DELETE FROM dbo.users", GuardLayer::Lexical),
            ("SELECT [unterminated FROM dbo.users", GuardLayer::Lexical),
            ("SELECT * INTO #tmp FROM dbo.users", GuardLayer::Syntax),
            ("SELECT * FROM dbo.users WITH (UPDLOCK)", GuardLayer::Syntax),
            ("SELECT * FROM dbo.users WITH (XLOCK)", GuardLayer::Syntax),
            ("SELECT * FROM dbo.users WITH (HOLDLOCK)", GuardLayer::Syntax),
            ("SELECT * FROM dbo.users WITH (TABLOCKX)", GuardLayer::Syntax),
            ("SELECT * FROM OPENROWSET('SQLNCLI', 'Server=x;', 'SELECT 1')", GuardLayer::Syntax),
            ("SELECT * FROM OPENDATASOURCE('SQLNCLI', 'Data Source=x')", GuardLayer::Syntax),
            ("SELECT xp_dirtree('C:\\')", GuardLayer::Syntax),
            ("SELECT sp_oacreate('WScript.Shell', 1)", GuardLayer::Syntax),
        ];
        for (sql, expected_layer) in mssql_bad {
            let err = validate_read_only_sql(sql, DbType::SqlServer)
                .expect_err(&format!("SQL Server should reject: {sql}"));
            assert_eq!(err.layer, expected_layer, "wrong layer for '{sql}': {err:?}");
        }

        let sqlite_bad = [
            ("PRAGMA table_info(users)", GuardLayer::Lexical),
            ("ATTACH DATABASE '/tmp/x.db' AS x", GuardLayer::Lexical),
            ("VACUUM", GuardLayer::Lexical),
            ("INSERT INTO users VALUES (1)", GuardLayer::Lexical),
            ("SELECT load_extension('/tmp/evil.so')", GuardLayer::Syntax),
            ("SELECT writefile('/tmp/pwn', 'hi')", GuardLayer::Syntax),
            ("SELECT readfile('/etc/passwd')", GuardLayer::Syntax),
        ];
        for (sql, expected_layer) in sqlite_bad {
            let err = validate_read_only_sql(sql, DbType::Sqlite)
                .expect_err(&format!("SQLite should reject: {sql}"));
            assert_eq!(err.layer, expected_layer, "wrong layer for '{sql}': {err:?}");
        }

        // Extra dialect.json forbidden functions enforced on JDBC queries (both scalar and table-valued!)
        let extras = vec!["s3".to_string(), "read_parquet".to_string()];
        assert!(
            validate_read_only_sql_with_extras(
                "SELECT * FROM s3('https://bucket/secret.parquet')",
                DbType::Jdbc,
                &extras
            )
            .is_err()
        );
        assert!(
            validate_read_only_sql_with_extras(
                "SELECT * FROM read_parquet('/etc/secret.parquet')",
                DbType::Jdbc,
                &extras
            )
            .is_err()
        );
    }
}
