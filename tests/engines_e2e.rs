use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use dbeaver_mcp_rs::config::AppConfig;
use dbeaver_mcp_rs::db::sqlite;
use dbeaver_mcp_rs::db::{ErrorKind, QueryLimits, StatementOutcome};
use dbeaver_mcp_rs::dbeaver::crypto::encrypt_credentials_bytes;
use dbeaver_mcp_rs::dbeaver::url::{ParsedTarget, SslPreference};
use dbeaver_mcp_rs::mcp::handle_raw_message;
use dbeaver_mcp_rs::redact::Redactor;
use serde_json::{Value, json};
use sqlx::sqlite::{SqliteConnectOptions, SqliteConnection};
use sqlx::{Connection, Executor};
use tempfile::TempDir;

#[tokio::test]
async fn sqlite_native_e2e_reads_masks_truncates_and_enforces_os_readonly() {
    let tmp = TempDir::new().expect("tempdir");
    let db_path = tmp.path().join("secret_customer_vault.sqlite");

    // 1. Create a real SQLite database with sensitive PII & binary data
    {
        let opts = SqliteConnectOptions::new()
            .filename(&db_path)
            .create_if_missing(true);
        let mut conn = SqliteConnection::connect_with(&opts)
            .await
            .expect("create sqlite db");
        conn.execute(
            "CREATE TABLE customers (
                id INTEGER PRIMARY KEY,
                full_name TEXT,
                email TEXT,
                phone TEXT,
                ssn TEXT,
                password_hash TEXT,
                balance REAL,
                payload BLOB
            )",
        )
        .await
        .unwrap();

        for i in 1..=5 {
            sqlx::query(
                "INSERT INTO customers (id, full_name, email, phone, ssn, password_hash, balance, payload)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            )
            .bind(i)
            .bind(format!("User {i}"))
            .bind(format!("alice{i}@example.com"))
            .bind(format!("1381234567{i}"))
            .bind(format!("123-45-678{i}"))
            .bind(format!("$2b$12$SecretHashValue{i}"))
            .bind(100.5 * (i as f64))
            .bind(b"hello_binary".as_slice())
            .execute(&mut conn)
            .await
            .unwrap();
        }
        conn.close().await.unwrap();
    }

    // 2. Build a synthetic DBeaver workspace pointing to this SQLite file (save-password: false)
    let ws = tmp.path().join("workspace6");
    let gen_dir = ws.join("General").join(".dbeaver");
    std::fs::create_dir_all(&gen_dir).unwrap();

    let url_path = db_path.to_string_lossy().replace('\\', "/");
    let ds = json!({
        "connections": {
            "sqlite-1": {
                "provider": "sqlite",
                "driver": "sqlite_jdbc",
                "name": "local-customers",
                "save-password": false,
                "configuration": {
                    "url": format!("jdbc:sqlite:{url_path}"),
                    "database": url_path
                }
            }
        }
    });
    std::fs::write(gen_dir.join("data-sources.json"), ds.to_string()).unwrap();

    let mut cfg = AppConfig::default();
    cfg.workspace_dir = ws;

    // 3. list_available_connections MUST report sqlite + available=true and NEVER leak local path
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "list_available_connections", "arguments": {} }
    });
    let list_resp = handle_raw_message(&list_req.to_string(), &cfg)
        .await
        .unwrap();
    let list_wire = list_resp.to_string();
    assert!(!list_wire.contains("secret_customer_vault"));
    assert!(!list_wire.contains("jdbc:sqlite"));

    let list_payload: Value =
        serde_json::from_str(list_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let conn_item = &list_payload["connections"][0];
    assert_eq!(conn_item["connectionName"], "local-customers");
    assert_eq!(conn_item["dbType"], "sqlite");
    assert_eq!(conn_item["available"], true);

    // 4. execute_read_only_query: reads rows, applies PII masking, truncates at maxRows, rejects writes
    let query_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "execute_read_only_query",
            "arguments": {
                "connectionName": "local-customers",
                "maxRows": 3,
                "statements": [
                    "SELECT id, full_name, email, phone, ssn, password_hash, balance, payload FROM customers ORDER BY id",
                    "DELETE FROM customers",
                    "SELECT load_extension('/tmp/evil.so')",
                    "SELECT COUNT(*) AS cnt FROM customers"
                ]
            }
        }
    });
    let query_resp = handle_raw_message(&query_req.to_string(), &cfg)
        .await
        .unwrap();
    let query_wire = query_resp.to_string();

    // PII & secrets must be completely masked on the wire
    for leaked in [
        "alice1@example.com",
        "13812345671",
        "123-45-6781",
        "$2b$12$SecretHashValue1",
        "secret_customer_vault",
    ] {
        assert!(
            !query_wire.contains(leaked),
            "SQLite response leaked sensitive data '{leaked}':\n{query_wire}"
        );
    }

    let q_payload: Value =
        serde_json::from_str(query_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let results = q_payload["results"].as_array().unwrap();
    assert_eq!(results.len(), 4);

    // Statement 0: 3 rows + truncated + maskedValues
    assert_eq!(results[0]["rows"].as_array().unwrap().len(), 3);
    assert_eq!(results[0]["truncated"], true);
    assert_eq!(results[0]["rowLimit"], 3);
    assert!(results[0]["maskedValues"].as_u64().unwrap() >= 12);
    assert_eq!(results[0]["rows"][0][0], 1);
    assert_eq!(results[0]["rows"][0][5], "[REDACTED]");
    // Base64 of "hello_binary"
    assert_eq!(results[0]["rows"][0][7], "aGVsbG9fYmluYXJ5");

    // Statement 1 & 2: rejected by guardrails
    assert_eq!(results[1]["error"]["kind"], "REJECTED");
    assert_eq!(results[1]["error"]["rejectedBy"], "LEXICAL");
    assert_eq!(results[2]["error"]["kind"], "REJECTED");
    assert_eq!(results[2]["error"]["rejectedBy"], "SYNTAX");

    // Statement 3: row count intact (5)
    assert_eq!(results[3]["rows"][0][0], 5);

    // 5. Direct Layer 3 check: even bypassing Layers 1 & 2, libsqlite3 SQLITE_OPEN_READONLY + PRAGMA query_only blocks writes!
    let target = ParsedTarget {
        host: "localhost".to_string(),
        port: 0,
        database: Some(url_path.clone()),
        oracle_service_kind: None,
        instance_name: None,
        trust_server_certificate: false,
        encrypt_strict: false,
        sqlite_path: Some(db_path.clone()),
        username: String::new(),
        password: String::new(),
        ssl: SslPreference::Disable,
        current_schema: None,
        raw_url: None,
        url_embedded_secrets: Vec::new(),
    };
    let mut redactor = Redactor::new();
    redactor.add_secret(db_path.to_string_lossy());
    let limits = QueryLimits {
        timeout: Duration::from_secs(5),
        ssh_connect_timeout: Duration::from_secs(5),
        max_rows: 10,
        max_value_length: 1024,
    };
    let outcomes = sqlite::execute_batch(
        &target,
        &redactor,
        &[Ok("INSERT INTO customers (id, full_name) VALUES (99, 'hack')".to_string())],
        limits,
        Instant::now() + Duration::from_secs(5),
    )
    .await;

    match &outcomes[0] {
        StatementOutcome::Error(env) => {
            assert_eq!(env.error.kind, ErrorKind::Permission);
            assert!(!env.error.message.contains("secret_customer_vault"));
        }
        other => panic!("expected Layer 3 read-only error, got {other:?}"),
    }
}

#[tokio::test]
async fn sqlserver_privacy_and_guardrails_e2e() {
    let tmp = TempDir::new().expect("tempdir");
    let gen_dir = tmp.path().join("General").join(".dbeaver");
    std::fs::create_dir_all(&gen_dir).unwrap();

    let ds = r#"{
        "connections": {
            "mssql-1": {
                "provider": "sqlserver",
                "driver": "mssql-jdbc",
                "name": "sales-mssql",
                "save-password": true,
                "configuration": {
                    "url": "jdbc:sqlserver://127.0.0.1:1;databaseName=SalesProd;encrypt=false;user=mssql_secret_user;password={Secret;Pass}}99}",
                    "host": "127.0.0.1",
                    "port": "1",
                    "database": "SalesProd"
                }
            }
        }
    }"#;
    std::fs::write(gen_dir.join("data-sources.json"), ds).unwrap();

    let mut cfg = AppConfig::default();
    cfg.workspace_dir = tmp.path().to_path_buf();
    cfg.timeout_seconds = 5;

    // 1. Listing exposes only safe fields
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "list_available_connections", "arguments": {} }
    });
    let list_resp = handle_raw_message(&list_req.to_string(), &cfg)
        .await
        .unwrap();
    let list_wire = list_resp.to_string();
    for secret in ["jdbc:", "SalesProd", "mssql_secret_user", "Secret;Pass}99", "127.0.0.1"] {
        assert!(!list_wire.contains(secret), "leaked '{secret}' in listing");
    }
    let list_payload: Value =
        serde_json::from_str(list_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(list_payload["connections"][0]["dbType"], "sqlserver");
    assert_eq!(list_payload["connections"][0]["available"], true);

    // 2. Dangerous T-SQL blocked before connect + connection error redacts all secrets
    let query_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "execute_read_only_query",
            "arguments": {
                "connectionName": "sales-mssql",
                "timeoutInSeconds": 2,
                "statements": [
                    "EXEC xp_cmdshell 'whoami'",
                    "SELECT * FROM dbo.orders WITH (UPDLOCK)",
                    "SELECT * FROM OPENROWSET('SQLNCLI', 'Server=x;', 'SELECT 1')",
                    "SELECT 1 AS ok"
                ]
            }
        }
    });
    let resp = handle_raw_message(&query_req.to_string(), &cfg)
        .await
        .unwrap();
    let wire = resp.to_string();
    for secret in ["mssql_secret_user", "Secret;Pass}99", "127.0.0.1", "jdbc:"] {
        assert!(!wire.contains(secret), "leaked '{secret}' in SQL Server response:\n{wire}");
    }
    let payload: Value =
        serde_json::from_str(resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let results = payload["results"].as_array().unwrap();
    assert_eq!(results[0]["error"]["kind"], "REJECTED");
    assert_eq!(results[0]["error"]["rejectedBy"], "LEXICAL");
    assert_eq!(results[1]["error"]["kind"], "REJECTED");
    assert_eq!(results[1]["error"]["rejectedBy"], "SYNTAX");
    assert_eq!(results[2]["error"]["kind"], "REJECTED");
    assert_eq!(results[2]["error"]["rejectedBy"], "SYNTAX");
    assert!(
        matches!(
            results[3]["error"]["kind"].as_str(),
            Some("CONNECTION" | "TIMEOUT")
        ),
        "expected CONNECTION or TIMEOUT, got {:?}",
        results[3]["error"]["kind"]
    );
}

#[tokio::test]
async fn jdbc_bridge_real_jvm_roundtrip_masking_and_zero_leak() {
    let Some((javac_exe, jar_exe)) = find_jdk_tools() else {
        eprintln!("Skipping JVM JDBC bridge E2E test: javac/jar not found in environment");
        return;
    };

    let tmp = TempDir::new().expect("tempdir");
    let data_root = tmp.path().join("DBeaverData");
    let ws = data_root.join("workspace6");
    let drivers_home = data_root.join("drivers");
    let jar_dir = drivers_home.join("custom");
    let databases_dir = tmp.path().join("databases");
    let custom_dialect_dir = databases_dir.join("customdb");

    std::fs::create_dir_all(ws.join("General").join(".dbeaver")).unwrap();
    std::fs::create_dir_all(ws.join(".metadata").join(".config")).unwrap();
    std::fs::create_dir_all(&jar_dir).unwrap();
    std::fs::create_dir_all(&custom_dialect_dir).unwrap();

    // 1. Compile a tiny in-memory mock java.sql.Driver JAR using JDK
    let mock_jar = build_mock_jdbc_driver_jar(&javac_exe, &jar_exe, &jar_dir);

    // 2. Write DBeaver drivers.xml referencing ${drivers_home}/custom/mock-driver.jar
    let drivers_xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<drivers>
  <provider id="customdb">
    <driver id="mock_jdbc" class="mock.MockJdbcDriver" url="jdbc:mockdb://{host}:{port}/{database}" port="9000">
      <library type="jar">
        <file path="${drivers_home}/custom/mock-driver.jar"/>
      </library>
    </driver>
  </provider>
</drivers>"#;
    std::fs::write(
        ws.join(".metadata").join(".config").join("drivers.xml"),
        drivers_xml,
    )
    .unwrap();

    // 3. Write declarative dialect.json with custom forbiddenFunctions & readOnlyTransactionSql
    std::fs::write(
        custom_dialect_dir.join("dialect.json"),
        r#"{
            "forbiddenFunctions": ["evil_custom_fn"],
            "readOnlyTransactionSql": "SET TRANSACTION READ ONLY",
            "connectionProperties": { "appName": "dbeaver-mcp-rs-test" }
        }"#,
    )
    .unwrap();

    // 4. Write data-sources.json & encrypted credentials-config.json
    let ds = r#"{
        "connections": {
            "custom-1": {
                "provider": "customdb",
                "driver": "mock_jdbc",
                "name": "mock-clickhouse",
                "save-password": true,
                "configuration": {
                    "url": "jdbc:mockdb://secret-ch.internal:9000/analytics",
                    "host": "secret-ch.internal",
                    "port": "9000",
                    "database": "analytics"
                }
            }
        }
    }"#;
    std::fs::write(ws.join("General").join(".dbeaver").join("data-sources.json"), ds).unwrap();

    let creds = r##"{
        "custom-1": {
            "#connection": {
                "user": "mock_ro_user",
                "password": "MockSecretPassword!77"
            }
        }
    }"##;
    std::fs::write(
        ws.join("General")
            .join(".dbeaver")
            .join("credentials-config.json"),
        encrypt_credentials_bytes(creds),
    )
    .unwrap();

    let mut cfg = AppConfig::default();
    cfg.workspace_dir = ws;
    cfg.dbeaver_drivers_home = Some(drivers_home);
    cfg.databases_dir = Some(databases_dir);
    cfg.timeout_seconds = 15;

    // 5. Verify list_available_connections returns dbType=jdbc, available=true, and ZERO leaks
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "list_available_connections", "arguments": {} }
    });
    let list_resp = handle_raw_message(&list_req.to_string(), &cfg)
        .await
        .unwrap();
    let list_wire = list_resp.to_string();
    for secret in [
        "jdbc:mockdb",
        "secret-ch.internal",
        "mock_ro_user",
        "MockSecretPassword!77",
        "mock-driver.jar",
        &mock_jar.to_string_lossy(),
    ] {
        assert!(!list_wire.contains(secret), "leaked '{secret}' in JDBC listing");
    }
    let list_payload: Value =
        serde_json::from_str(list_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    assert_eq!(list_payload["connections"][0]["dbType"], "jdbc");
    assert_eq!(list_payload["connections"][0]["available"], true);

    // 6. Run real JVM JDBC round-trip: dialect.json rejection + real SELECT with PII masking + secret error redaction
    let query_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "execute_read_only_query",
            "arguments": {
                "connectionName": "mock-clickhouse",
                "statements": [
                    "SELECT evil_custom_fn(1)",
                    "SELECT id, email, api_token, meta_flags FROM mock_users",
                    "SELECT * FROM fail_secret_table"
                ]
            }
        }
    });
    let query_resp = handle_raw_message(&query_req.to_string(), &cfg)
        .await
        .unwrap();
    let wire = query_resp.to_string();

    for secret in [
        "jdbc:mockdb",
        "secret-ch.internal",
        "mock_ro_user",
        "MockSecretPassword!77",
        "alice.jdbc@corp.example",
        "sk-live-secret-token-99999",
        "mock-driver.jar",
    ] {
        assert!(
            !wire.contains(secret),
            "PRIVACY VIOLATION: JDBC bridge leaked '{secret}':\n{wire}"
        );
    }

    let payload: Value =
        serde_json::from_str(query_resp["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
    let results = payload["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);

    // Statement 0: blocked by Rust Layer 2 using dialect.json forbiddenFunctions
    assert_eq!(results[0]["error"]["kind"], "REJECTED");
    assert_eq!(results[0]["error"]["rejectedBy"], "SYNTAX");

    // Statement 1: real JVM execution succeeded, read-only & rollback flags confirmed, PII masked by Rust!
    assert_eq!(
        results[1]["columns"],
        json!(["id", "email", "api_token", "meta_flags"])
    );
    assert_eq!(results[1]["rows"][0][0], 42);
    assert_eq!(results[1]["rows"][0][2], "[REDACTED]");
    // Verify MockJdbcDriver confirmed readOnly=true, autoCommit=false, readOnlyTransactionSql executed!
    assert_eq!(results[1]["rows"][0][3], "ro=true,ac=false,roSql=true");
    assert!(results[1]["maskedValues"].as_u64().unwrap() >= 2);

    // Statement 2: SQLException containing secret URL/password was properly classified & scrubbed!
    assert_eq!(results[2]["error"]["kind"], "UNKNOWN_IDENTIFIER");
    assert!(results[2]["error"]["message"].as_str().unwrap().contains("[REDACTED"));
}

fn find_jdk_tools() -> Option<(PathBuf, PathBuf)> {
    let (javac_name, jar_name) = if cfg!(windows) {
        ("javac.exe", "jar.exe")
    } else {
        ("javac", "jar")
    };

    let mut search_bins: Vec<PathBuf> = Vec::new();
    if let Ok(jh) = std::env::var("JAVA_HOME") {
        search_bins.push(PathBuf::from(jh).join("bin"));
    }
    if let Ok(path_var) = std::env::var("PATH") {
        search_bins.extend(std::env::split_paths(&path_var));
    }
    #[cfg(windows)]
    {
        if let Ok(pf) = std::env::var("ProgramFiles") {
            let adoptium = PathBuf::from(&pf).join("Eclipse Adoptium");
            if let Ok(rd) = std::fs::read_dir(&adoptium) {
                for entry in rd.flatten() {
                    search_bins.push(entry.path().join("bin"));
                }
            }
        }
    }

    for dir in search_bins {
        let jc = dir.join(javac_name);
        let jr = dir.join(jar_name);
        if jc.is_file() && jr.is_file() {
            return Some((jc, jr));
        }
    }
    None
}

fn build_mock_jdbc_driver_jar(javac: &Path, jar: &Path, dest_dir: &Path) -> PathBuf {
    let build_tmp = TempDir::new().unwrap();
    let src_dir = build_tmp.path().join("mock");
    let cls_dir = build_tmp.path().join("classes");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::create_dir_all(&cls_dir).unwrap();

    let java_src = r#"package mock;
import java.lang.reflect.*;
import java.sql.*;
import java.util.*;
import java.util.logging.Logger;

public class MockJdbcDriver implements Driver {
    @Override
    public Connection connect(String url, Properties info) throws SQLException {
        if (!acceptsURL(url)) return null;
        final String secretUrl = url;
        final String secretPass = info.getProperty("password", "");
        final boolean[] readOnly = { false };
        final boolean[] autoCommit = { true };
        final boolean[] roSqlRan = { false };

        return (Connection) Proxy.newProxyInstance(
            Connection.class.getClassLoader(),
            new Class<?>[]{ Connection.class },
            (proxy, method, args) -> {
                switch (method.getName()) {
                    case "setReadOnly": readOnly[0] = (Boolean) args[0]; return null;
                    case "isReadOnly": return readOnly[0];
                    case "setAutoCommit": autoCommit[0] = (Boolean) args[0]; return null;
                    case "getAutoCommit": return autoCommit[0];
                    case "rollback":
                    case "close": return null;
                    case "createStatement":
                        return createMockStatement(secretUrl, secretPass, readOnly, autoCommit, roSqlRan);
                    default:
                        return defaultReturn(method.getReturnType());
                }
            }
        );
    }

    private static Statement createMockStatement(
        String secretUrl, String secretPass,
        boolean[] readOnly, boolean[] autoCommit, boolean[] roSqlRan
    ) {
        final ResultSet[] currentRs = { null };
        return (Statement) Proxy.newProxyInstance(
            Statement.class.getClassLoader(),
            new Class<?>[]{ Statement.class },
            (proxy, method, args) -> {
                switch (method.getName()) {
                    case "execute": {
                        String sql = String.valueOf(args[0]);
                        if (sql.toUpperCase(Locale.ROOT).startsWith("SET TRANSACTION READ ONLY")) {
                            roSqlRan[0] = true;
                            currentRs[0] = null;
                            return false;
                        }
                        if (sql.contains("fail_secret_table")) {
                            throw new SQLException(
                                "Table 'fail_secret_table' does not exist at " + secretUrl + " password=" + secretPass,
                                "42S02"
                            );
                        }
                        String flags = "ro=" + readOnly[0] + ",ac=" + autoCommit[0] + ",roSql=" + roSqlRan[0];
                        currentRs[0] = createMockResultSet(flags);
                        return true;
                    }
                    case "getResultSet": return currentRs[0];
                    case "setQueryTimeout":
                    case "setMaxRows":
                    case "setFetchSize":
                    case "close": return null;
                    default: return defaultReturn(method.getReturnType());
                }
            }
        );
    }

    private static ResultSet createMockResultSet(String flags) {
        final String[] cols = { "id", "email", "api_token", "meta_flags" };
        final Object[] row = { Long.valueOf(42L), "alice.jdbc@corp.example", "sk-live-secret-token-99999", flags };
        final int[] cursor = { -1 };

        ResultSetMetaData meta = (ResultSetMetaData) Proxy.newProxyInstance(
            ResultSetMetaData.class.getClassLoader(),
            new Class<?>[]{ ResultSetMetaData.class },
            (proxy, method, args) -> {
                switch (method.getName()) {
                    case "getColumnCount": return cols.length;
                    case "getColumnLabel":
                    case "getColumnName": return cols[((Integer) args[0]) - 1];
                    default: return defaultReturn(method.getReturnType());
                }
            }
        );

        return (ResultSet) Proxy.newProxyInstance(
            ResultSet.class.getClassLoader(),
            new Class<?>[]{ ResultSet.class },
            (proxy, method, args) -> {
                switch (method.getName()) {
                    case "getMetaData": return meta;
                    case "next": cursor[0]++; return cursor[0] == 0;
                    case "getObject": return row[((Integer) args[0]) - 1];
                    case "wasNull": return false;
                    case "close": return null;
                    default: return defaultReturn(method.getReturnType());
                }
            }
        );
    }

    private static Object defaultReturn(Class<?> t) {
        if (t == boolean.class) return false;
        if (t == int.class) return 0;
        if (t == long.class) return 0L;
        return null;
    }

    @Override public boolean acceptsURL(String url) { return url != null && url.startsWith("jdbc:mockdb:"); }
    @Override public DriverPropertyInfo[] getPropertyInfo(String url, Properties info) { return new DriverPropertyInfo[0]; }
    @Override public int getMajorVersion() { return 1; }
    @Override public int getMinorVersion() { return 0; }
    @Override public boolean jdbcCompliant() { return false; }
    @Override public Logger getParentLogger() throws SQLFeatureNotSupportedException { throw new SQLFeatureNotSupportedException(); }
}
"#;
    let src_file = src_dir.join("MockJdbcDriver.java");
    std::fs::write(&src_file, java_src).unwrap();

    let status = Command::new(javac)
        .args(["--release", "17", "-d"])
        .arg(&cls_dir)
        .arg(&src_file)
        .status()
        .expect("run javac");
    assert!(status.success(), "javac failed compiling MockJdbcDriver");

    let out_jar = dest_dir.join("mock-driver.jar");
    let jar_status = Command::new(jar)
        .args(["--create", "--file"])
        .arg(&out_jar)
        .arg("-C")
        .arg(&cls_dir)
        .arg(".")
        .status()
        .expect("run jar");
    assert!(jar_status.success(), "jar failed packaging mock-driver.jar");

    out_jar
}
