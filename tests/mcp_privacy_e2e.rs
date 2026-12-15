use std::collections::HashSet;

use dbeaver_mcp_rs::config::AppConfig;
use dbeaver_mcp_rs::dbeaver::crypto::encrypt_credentials_bytes;
use dbeaver_mcp_rs::mcp::handle_raw_message;
use serde_json::{Value, json};
use tempfile::TempDir;

fn create_synthetic_workspace() -> TempDir {
    let dir = TempDir::new().expect("tempdir");

    let general = dir.path().join("General").join(".dbeaver");
    std::fs::create_dir_all(&general).unwrap();

    let ds = r#"{
        "connections": {
            "mysql-embedded": {
                "provider": "mysql",
                "driver": "mysql8",
                "name": "shop-mysql",
                "save-password": true,
                "configuration": {
                    "url": "jdbc:mysql://127.0.0.1:1/shop_prod?user=shop_secret_user&password=SuperSecretUrlPass!99&useSSL=false",
                    "host": "127.0.0.1",
                    "port": "1",
                    "database": "shop_prod"
                }
            },
            "pg-vault": {
                "provider": "postgresql",
                "driver": "postgres-jdbc",
                "name": "warehouse-pg",
                "save-password": true,
                "configuration": {
                    "url": "jdbc:postgresql://pg-private.corp.local:5432/dw_main?sslmode=require",
                    "host": "pg-private.corp.local",
                    "port": "5432",
                    "database": "dw_main"
                }
            },
            "ora-prod": {
                "provider": "oracle",
                "driver": "oracle_thin",
                "name": "erp-oracle",
                "save-password": true,
                "configuration": {
                    "url": "jdbc:oracle:thin:ora_secret_user/OraUrlSecret!55@//127.0.0.1:1/FREEPDB1",
                    "host": "127.0.0.1",
                    "port": "1",
                    "database": "FREEPDB1"
                }
            },
            "pg-ssh": {
                "provider": "postgresql",
                "driver": "postgres-jdbc",
                "name": "ssh-only-db",
                "save-password": true,
                "configuration": {
                    "url": "jdbc:postgresql://10.8.8.8:5432/secret_db",
                    "handlers": {
                        "ssh_tunnel": {
                            "enabled": true,
                            "save-password": true,
                            "properties": {
                                "host": "127.0.0.1",
                                "port": 1,
                                "authType": "PASSWORD"
                            }
                        }
                    }
                }
            }
        }
    }"#;
    std::fs::write(general.join("data-sources.json"), ds).unwrap();

    let creds = r##"{
        "pg-vault": {
            "#connection": {
                "user": "dw_secret_reader",
                "password": "VaultPassword!2026"
            }
        },
        "mysql-embedded": {
            "#connection": {
                "user": "",
                "password": ""
            }
        },
        "pg-ssh": {
            "#connection": {
                "user": "pg_ssh_user",
                "password": "PgSshDbPassword!88"
            },
            "network/ssh_tunnel": {
                "user": "ops_ssh",
                "password": "BastionSecretPassword!99"
            }
        }
    }"##;
    std::fs::write(
        general.join("credentials-config.json"),
        encrypt_credentials_bytes(creds),
    )
    .unwrap();

    dir
}

#[tokio::test]
async fn mcp_protocol_and_strict_privacy_guarantees() {
    let ws = create_synthetic_workspace();
    let mut cfg = AppConfig::default();
    cfg.workspace_dir = ws.path().to_path_buf();
    cfg.timeout_seconds = 5;

    // 1. Initialize handshake
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "test-client", "version": "1.0" }
        }
    });
    let init_resp = handle_raw_message(&init_req.to_string(), &cfg)
        .await
        .expect("initialize response");
    assert_eq!(init_resp["result"]["serverInfo"]["name"], "dbeaver-mcp-rs");
    assert_eq!(init_resp["result"]["protocolVersion"], "2025-03-26");

    // 2. Notification returns None
    let notif = json!({ "jsonrpc": "2.0", "method": "notifications/initialized" });
    assert!(handle_raw_message(&notif.to_string(), &cfg).await.is_none());

    // 3. List tools
    let tools_req = json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" });
    let tools_resp = handle_raw_message(&tools_req.to_string(), &cfg)
        .await
        .unwrap();
    let tools = tools_resp["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 2);

    // 4. list_available_connections MUST NOT leak any URL, host, port, db, user, password, or path
    let list_req = json!({
        "jsonrpc": "2.0",
        "id": 3,
        "method": "tools/call",
        "params": {
            "name": "list_available_connections",
            "arguments": {}
        }
    });
    let list_resp = handle_raw_message(&list_req.to_string(), &cfg)
        .await
        .unwrap();
    let list_wire = list_resp.to_string();

    for secret in [
        "jdbc:",
        "127.0.0.1",
        "shop_prod",
        "shop_secret_user",
        "SuperSecretUrlPass!99",
        "pg-private.corp.local",
        "dw_main",
        "dw_secret_reader",
        "VaultPassword!2026",
        "ora_secret_user",
        "OraUrlSecret!55",
        "FREEPDB1",
        "10.8.8.8",
        "secret_db",
        "bastion.corp.local",
        "ops_ssh",
        "5432",
        "\"url\"",
        "\"password\"",
        "\"host\"",
    ] {
        assert!(
            !list_wire.contains(secret),
            "PRIVACY VIOLATION: leaked '{secret}' in list_available_connections output:\n{list_wire}"
        );
    }

    let payload_text = list_resp["result"]["content"][0]["text"].as_str().unwrap();
    let payload: Value = serde_json::from_str(payload_text).unwrap();
    let conns = payload["connections"].as_array().unwrap();
    assert_eq!(conns.len(), 4);

    // Ensure every connection object ONLY contains allowed keys
    let allowed_keys: HashSet<&str> = [
        "connectionName",
        "project",
        "name",
        "dbType",
        "available",
        "unavailableReason",
    ]
    .into_iter()
    .collect();
    for conn in conns {
        for key in conn.as_object().unwrap().keys() {
            assert!(
                allowed_keys.contains(key.as_str()),
                "Unexpected field '{key}' in connection listing: {conn}"
            );
        }
    }

    // 5. execute_read_only_query blocks malicious SQL before even opening a connection
    let bad_sql_req = json!({
        "jsonrpc": "2.0",
        "id": 4,
        "method": "tools/call",
        "params": {
            "name": "execute_read_only_query",
            "arguments": {
                "connectionName": "warehouse-pg",
                "statements": [
                    "DELETE FROM users",
                    "SELECT pg_read_file('/etc/passwd')",
                    "SELECT * FROM users FOR UPDATE"
                ]
            }
        }
    });
    let bad_sql_resp = handle_raw_message(&bad_sql_req.to_string(), &cfg)
        .await
        .unwrap();
    let res_text = bad_sql_resp["result"]["content"][0]["text"].as_str().unwrap();
    let res_json: Value = serde_json::from_str(res_text).unwrap();
    let results = res_json["results"].as_array().unwrap();
    assert_eq!(results.len(), 3);
    assert_eq!(results[0]["error"]["kind"], "REJECTED");
    assert_eq!(results[0]["error"]["rejectedBy"], "LEXICAL");
    assert_eq!(results[1]["error"]["kind"], "REJECTED");
    assert_eq!(results[1]["error"]["rejectedBy"], "SYNTAX");
    assert_eq!(results[2]["error"]["kind"], "REJECTED");
    assert_eq!(results[2]["error"]["rejectedBy"], "SYNTAX");

    // 6. Connection failure error MUST redact embedded URL, host, IP, username, and password
    let conn_fail_req = json!({
        "jsonrpc": "2.0",
        "id": 5,
        "method": "tools/call",
        "params": {
            "name": "execute_read_only_query",
            "arguments": {
                "connectionName": "shop-mysql",
                "statements": ["SELECT 1"],
                "timeoutInSeconds": 2
            }
        }
    });
    let conn_fail_resp = handle_raw_message(&conn_fail_req.to_string(), &cfg)
        .await
        .unwrap();
    let fail_wire = conn_fail_resp.to_string();
    for secret in [
        "127.0.0.1",
        "shop_secret_user",
        "SuperSecretUrlPass!99",
        "jdbc:",
    ] {
        assert!(
            !fail_wire.contains(secret),
            "PRIVACY VIOLATION: leaked '{secret}' in connection error:\n{fail_wire}"
        );
    }

    // 7. SSH connection failure must NEVER fall back to direct connect and must NOT leak SSH secrets
    let ssh_fail_req = json!({
        "jsonrpc": "2.0",
        "id": 6,
        "method": "tools/call",
        "params": {
            "name": "execute_read_only_query",
            "arguments": {
                "connectionName": "ssh-only-db",
                "statements": ["SELECT 1"],
                "timeoutInSeconds": 2
            }
        }
    });
    let ssh_fail_resp = handle_raw_message(&ssh_fail_req.to_string(), &cfg)
        .await
        .unwrap();
    let ssh_fail_wire = ssh_fail_resp.to_string();
    assert!(ssh_fail_wire.contains("SSH hop 1"));
    for secret in [
        "10.8.8.8",
        "secret_db",
        "ops_ssh",
        "BastionSecretPassword!99",
        "PgSshDbPassword!88",
        "127.0.0.1",
    ] {
        assert!(
            !ssh_fail_wire.contains(secret),
            "PRIVACY VIOLATION: leaked '{secret}' in SSH error:\n{ssh_fail_wire}"
        );
    }

    // 7b. Oracle guard rejection & connection failure zero-leak
    let ora_req = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {
            "name": "execute_read_only_query",
            "arguments": {
                "connectionName": "erp-oracle",
                "statements": [
                    "SELECT utl_http.request('http://evil') FROM DUAL",
                    "SELECT 1 FROM DUAL"
                ],
                "timeoutInSeconds": 2
            }
        }
    });
    let ora_resp = handle_raw_message(&ora_req.to_string(), &cfg)
        .await
        .unwrap();
    let ora_wire = ora_resp.to_string();
    assert!(ora_wire.contains("REJECTED"));
    for secret in ["ora_secret_user", "OraUrlSecret!55", "127.0.0.1", "jdbc:"] {
        assert!(
            !ora_wire.contains(secret),
            "PRIVACY VIOLATION: leaked '{secret}' in Oracle response:\n{ora_wire}"
        );
    }

    // 8. Allowlist / denylist filtering works properly
    cfg.allowed_connections = Some(["shop-mysql".to_string()].into_iter().collect());
    let filtered_resp = handle_raw_message(&list_req.to_string(), &cfg)
        .await
        .unwrap();
    let filtered_text = filtered_resp["result"]["content"][0]["text"].as_str().unwrap();
    let filtered_json: Value = serde_json::from_str(filtered_text).unwrap();
    assert_eq!(filtered_json["connections"].as_array().unwrap().len(), 1);
    assert_eq!(filtered_json["connections"][0]["connectionName"], "shop-mysql");
}

#[test]
fn real_binary_stdio_handshake_and_zero_leak() {
    use std::io::Write;
    use std::process::{Command, Stdio};

    let ws = create_synthetic_workspace();
    let bin = env!("CARGO_BIN_EXE_dbeaver-mcp-rs");

    let mut child = Command::new(bin)
        .env("DBEAVERMCP_DBEAVER_WORKSPACE_DIR", ws.path())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn dbeaver-mcp-rs binary");

    {
        let stdin = child.stdin.as_mut().expect("stdin");
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-03-26",
                    "capabilities": {},
                    "clientInfo": { "name": "stdio-e2e", "version": "1.0" }
                }
            })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })
        )
        .unwrap();
        writeln!(
            stdin,
            "{}",
            json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "list_available_connections", "arguments": {} }
            })
        )
        .unwrap();
    }

    let output = child.wait_with_output().expect("wait for binary");
    assert!(
        output.status.success(),
        "binary exited with failure: {}",
        String::from_utf8_lossy(&output.stderr)
    );

    let stdout_text = String::from_utf8(output.stdout).expect("utf8 stdout");
    let stderr_text = String::from_utf8(output.stderr).expect("utf8 stderr");
    assert!(stderr_text.trim().is_empty(), "unexpected stderr: {stderr_text}");

    let lines: Vec<&str> = stdout_text.lines().filter(|l| !l.trim().is_empty()).collect();
    assert_eq!(lines.len(), 2, "expected 2 JSON-RPC responses (initialize + tools/call)");

    let init: Value = serde_json::from_str(lines[0]).expect("valid JSON line 1");
    assert_eq!(init["id"], 1);
    assert_eq!(init["result"]["serverInfo"]["name"], "dbeaver-mcp-rs");

    let list: Value = serde_json::from_str(lines[1]).expect("valid JSON line 2");
    assert_eq!(list["id"], 2);
    assert_eq!(list["result"]["isError"], false);

    for secret in [
        "jdbc:",
        "SuperSecretUrlPass!99",
        "VaultPassword!2026",
        "pg-private.corp.local",
        "bastion.corp.local",
        "shop_secret_user",
        "dw_secret_reader",
    ] {
        assert!(
            !stdout_text.contains(secret) && !stderr_text.contains(secret),
            "Binary leaked secret '{secret}'"
        );
    }
}

