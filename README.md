# dbeaver-mcp-rs

**English** | [简体中文](README.zh-CN.md)

> **`rs` = Rust & Security** — A privacy-first, pure-Rust [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server that lets AI tools run strictly **read-only SQL** against your local [DBeaver](https://dbeaver.io/) PostgreSQL and MySQL connections (including multi-hop SSH tunnels) **without exposing connection URLs, credentials, or sensitive PII/secrets in query results to the LLM**.

Inspired by [FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp), rebuilt from scratch in Rust: a single ~15 MB native executable with instant cold start, zero JVM or OpenSSL dependencies, and privacy enforced across connection listings, error redaction, and query-result masking.

---

## Install with an AI Agent

Using **Antigravity**, **Claude Code**, **Codex**, or **Cursor**? Just send this prompt to your agent:

```text
Help me install https://github.com/yjgoo/dbeaver-mcp-rs
```

The agent will download the matching prebuilt binary from [Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases), verify `SHA256SUMS.txt`, and configure `dbeaver-mcp` in your MCP settings automatically. Prefer doing it manually? Jump to [Quick Start](#quick-start) or [Configuring AI Tools](#configuring-ai-tools).

---

## Why `Rust & Security`?

| Aspect | Traditional / Original Setup | `dbeaver-mcp-rs` (**Rust & Security**) |
|---|---|---|
| **Connection Listing Exposure** | Returns raw JDBC `url` (if a URL embeds a password or internal host/IP, it enters the LLM context verbatim) | **Privacy by Construction**: `ConnectionListing` only includes `connectionName`, `project`, `name`, `dbType`, `available`, and a fixed `unavailableReason` enum—`url`, `host`, `port`, and `password` fields do not exist on the response struct |
| **Error Output Privacy** | Driver errors often echo `user@ip`, JDBC URLs, or local file paths | **End-to-End Redaction (`Redactor`)**: scrubs raw URLs, plaintext & URL-encoded passwords, hostnames, `IP:port`, usernames, auth error fragments, and `DBeaverData` paths before any error leaves the server |
| **Query Result Data Privacy** | Returns raw PII, tokens, and secrets from database rows verbatim | **Automatic Sensitive Data Masking (`DataMasker`)**: enabled by default (`standard` mode), masks secret/PII columns, checksum-verified ID cards & bank cards, phones, emails, API keys, JWTs, private keys, and nested JSON fields before rows reach the LLM |
| **Credential Handling** | Decrypts saved credentials file | Decrypts `credentials-config.json` (AES-128-CBC) strictly in memory and resolves URL-embedded credentials seamlessly; custom `Debug` impls redact all sensitive fields (`[REDACTED]`) with zero credential logging |
| **Read-Only Guardrails** | 4-layer read-only protection | Full **4-layer read-only protection** plus blocking MySQL `/*!...*/` executable comments, `INTO OUTFILE/DUMPFILE`, `:=` session variable assignment, `SHOW VARIABLES`, and 100+ dangerous functions |
| **Access Scoping** | Exposes every connection in the workspace | Optional `DBEAVERMCP_ALLOWED_CONNECTIONS` / `DBEAVERMCP_DENIED_CONNECTIONS` allowlist and denylist filtering |
| **Runtime Footprint** | ~90 MB bundle (with JRE), 256 MB default heap cap | **~15 MB standalone native binary**, pure Rust + `rustls` + `russh`, zero external runtime dependencies |

---

## Supported Databases

| Database | Status | TLS | Notes |
|---|---|---|---|
| **PostgreSQL** | Supported | `rustls` (`sslmode=disable/allow/prefer/require/verify-ca/verify-full`) | Enforces `default_transaction_read_only=on`, `BEGIN TRANSACTION READ ONLY`, and `SET LOCAL statement_timeout` |
| **MySQL / MariaDB** | Supported | `rustls` (`sslMode`, `useSSL`) | Enforces `SET SESSION TRANSACTION READ ONLY` and `START TRANSACTION READ ONLY`; automatically uses text protocol for `SHOW`/`DESCRIBE`/`EXPLAIN` (avoiding MySQL `ER_UNSUPPORTED_PS 1295`) |
| **SSH Tunnel Connections** | Supported | Pure-Rust `russh` (`ring`) | Password, keyboard-interactive, private key (OpenSSH/PEM/PKCS#8/PuTTY `.ppk`, with or without passphrase), SSH agent (`SSH_AUTH_SOCK`, Windows OpenSSH Agent, Pageant), and multi-hop jump servers |
| **Other Databases** | Not yet supported | — | Reported as `UNSUPPORTED_DATABASE` |

---

## Security Architecture

### 1. Privacy by Construction

- **Minimal Listing Schema**: `list_available_connections` returns only connection identity and availability metadata:
  ```json
  {
    "connections": [
      {
        "connectionName": "orders-dev",
        "project": "General",
        "name": "orders-dev",
        "dbType": "mysql",
        "available": true
      }
    ]
  }
  ```
- **Multi-Project Disambiguation**: Matches DBeaver workspace conventions:
  - Globally unique name → `<name>`
  - Duplicate across projects → `<project>/<name>`
  - Duplicate within the same project → `<project>/<name> [<id>]`
- **Automatic Error Scrubbing**: Every connection, authentication, or execution failure passes through `Redactor::scrub` to strip registered URLs, credentials, hosts, and usernames, plus regex scrubbers for `jdbc:...`, native URIs, `password=...`, `for user '...'@'...'`, `IP:port`, and local `DBeaverData` paths.

### 2. Four-Layer Read-Only SQL Protection

Every statement passes four independent layers before returning rows:

1. **Lexical Guard**:
   - Enforces a single statement per item (strips at most one trailing `;`; rejects multi-statement input).
   - Rejects unterminated strings/identifiers/comments, nested block comments (`/* /* ... */ */`), `//` ambiguity, and MySQL executable conditional comments (`/*!50000 ... */`).
   - Requires the leading keyword to be one of `SELECT`, `WITH`, `EXPLAIN`, `SHOW`, `VALUES`, `DESCRIBE`, or `DESC`.
2. **AST Syntax Guard (`sqlparser`)**:
   - Parses with `PostgreSqlDialect` or `MySqlDialect` and recursively inspects the entire AST.
   - Blocks all DML/DDL/transaction/permission/session statements and data-modifying CTEs (e.g., `WITH d AS (DELETE ... RETURNING *) SELECT * FROM d`).
   - Blocks locking clauses (`FOR UPDATE`, `FOR SHARE`, `LOCK IN SHARE MODE`), `SELECT ... INTO` / `INTO OUTFILE` / `INTO DUMPFILE`, MySQL `:=` variable assignment, `NEXTVAL`, and `SHOW VARIABLES`.
   - Blocks dialect-specific dangerous functions (including schema-qualified calls like `pg_catalog.pg_read_file`):
     - **PostgreSQL**: 100+ functions including `pg_read_file`, `pg_terminate_backend`, `dblink*`, `lo_*`, `set_config`, `current_setting`, `pg_advisory_lock*`, `query_to_xml*`, `pg_sleep*`, `nextval`, and `setval`.
     - **MySQL**: `load_file`, `get_lock`, `release_lock`, `release_all_locks`, `is_free_lock`, `is_used_lock`, `sleep`, `benchmark`, `sys_exec`, `sys_eval`, and GTID/replication wait functions.
3. **Database-Level Read-Only Enforcement**:
   - **PostgreSQL**: Startup option `default_transaction_read_only=on`, per-statement `BEGIN TRANSACTION READ ONLY`, and `SET LOCAL statement_timeout`.
   - **MySQL**: Session-level `SET SESSION TRANSACTION READ ONLY`, per-statement `START TRANSACTION READ ONLY`, and best-effort `SET SESSION max_execution_time`.
4. **Mandatory Rollback & Resource Bounds**:
   - Every tool call opens a fresh connection, rolls back unconditionally after every statement, and closes the connection before returning.
   - Enforces whole-call timeout (default 30s), row limit (default 200, ceiling 5000), and per-cell truncation (default 65,536 chars or raw bytes before Base64 encoding).

### 3. Privacy-Safe SSH Tunnels

Connections configured with DBeaver's SSH Tunnel tab work transparently:

- **Authentication**: Password (with keyboard-interactive fallback), private key files or inline keys (OpenSSH ed25519/RSA/ECDSA, PEM, PKCS#8, and PuTTY `.ppk`, with or without passphrase), and SSH agents (`SSH_AUTH_SOCK`, Windows OpenSSH Authentication Agent `\\.\pipe\openssh-ssh-agent`, and Pageant).
- **Multi-Hop Jump Servers**: Supports chained DBeaver jump servers in configured order (`jumpServer0`, `jumpServer1`, ... → final bastion → database).
- **Loopback Isolation & No Fallback**: Each call opens a fresh tunnel bound strictly to `127.0.0.1` (ephemeral port) and tears it down before returning. An SSH-enabled connection **never** falls back to connecting directly.
- **Zero-Leak SSH Errors**: SSH errors only identify the hop index (e.g., `SSH hop 1: authentication failed`)—bastion hosts, usernames, passwords, passphrases, and local private key paths are scrubbed and never sent to the LLM.
- **Host Keys**: Matches DBeaver's default behavior (accepts SSH server host keys without interactive verification).

### 4. Automatic Sensitive Data Masking (Query Results)

Enabled by default (`DBEAVERMCP_MASKING_MODE=standard`), every cell returned by `execute_read_only_query` passes through a two-layer masking engine before leaving the process:

- **Layer A — Column-Aware Masking** (handles `snake_case`, `camelCase`, table-qualified names, and Chinese column aliases, while exempting metadata suffixes like `_at`, `_count`, `_verified`, `is_*`):
  - **Hard Secrets** (`password`, `passwd`, `secret`, `api_key`, `access_token`, `private_key`, `cvv`, `salt`, `密码`, `密钥`, etc.) → `[REDACTED]`
  - **Phone / Mobile** → `138****5678`
  - **Email** → `a***@example.com`
  - **ID Card / Passport / SSN** → `1101**********002X`
  - **Bank Card / Account / IBAN** → `6222***********0123`
  - **Personal / Real Name** (`real_name`, `full_name`, `holder_name`, `姓名`, etc.) → `张**` / `A*** S***`
  - **Address** → keeps only high-level prefix (`上海市浦东新****`) or `[REDACTED]`
- **Layer B — Value-Pattern & Recursive JSON Masking** (catches sensitive values even in aliased columns like `SELECT mobile AS x` or inside `JSON`/`JSONB`/`TEXT` payloads):
  - PEM private key blocks, JWTs, cloud/API keys (`sk-`, `AKIA...`, `LTAI...`, `ghp_...`, `AIza...`, `Bearer ...`), embedded DB URLs, inline `password=...` pairs
  - Emails, Chinese mainland mobile numbers, US SSNs
  - **Checksum-verified** Chinese 18-digit Resident ID numbers (ISO 7064 MOD 11-2) and payment bank card numbers (Luhn + card BIN prefix), avoiding false positives on 18/19-digit order or Snowflake IDs
  - Recursive key + value inspection inside both native `JSON`/`JSONB` columns and JSON strings stored in `TEXT`/`VARCHAR`
- **Modes & Customization**:
  - `standard` *(default)*: all rules above
  - `strict`: additionally masks `username`/`nickname`/`ip` columns and IPv4 addresses in values
  - `off`: disables result-set masking
  - Customize with `DBEAVERMCP_MASKING_EXTRA_COLUMNS`, `DBEAVERMCP_MASKING_ALLOW_COLUMNS`, and `DBEAVERMCP_MASKING_EXTRA_REGEX`. When masking modifies cells, the result includes `"maskedValues": <count>`.

### 5. What This Does Not Cover

No application-layer guard replaces proper database access control:

- **Database Users with Write Privileges**: The strongest guarantee is connecting with a database account granted **only `SELECT`** on permitted schemas/tables.
- **Side-Effecting User-Defined Functions (UDFs)**: Custom functions with side effects cannot be exhaustively identified by a static denylist; do not grant `EXECUTE` on them to the read-only user.
- **Returned Query Data**: While built-in masking covers common PII, financial identifiers, and secrets (and supports custom columns/regexes), arbitrary domain-specific business data returned by `execute_read_only_query` still enters the LLM context—configure `DBEAVERMCP_MASKING_EXTRA_COLUMNS` / `DBEAVERMCP_MASKING_EXTRA_REGEX` for custom sensitive fields.
- **Connection Display Names**: If a DBeaver connection's display name itself is a raw hostname/domain, rename it inside DBeaver to a friendly alias (e.g., `rds-prod`) so even the name stays non-sensitive.

---

## Quick Start

### Option 1: Download Prebuilt Binary (Recommended)

Download the archive for your platform from the [Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases) page:

- Windows x64: `dbeaver-mcp-rs-<version>-windows-x64.zip`
- Linux x64: `dbeaver-mcp-rs-<version>-linux-x64.tar.gz`
- macOS Apple Silicon (ARM64): `dbeaver-mcp-rs-<version>-macos-arm64.tar.gz`
- macOS Intel (x64): `dbeaver-mcp-rs-<version>-macos-x64.tar.gz`

Every release includes `SHA256SUMS.txt` for integrity verification. Extract the archive and point your AI tool to `dbeaver-mcp-rs.exe` (Windows) or `dbeaver-mcp-rs` (Linux/macOS).

### Option 2: Build from Source

#### Prerequisites

- Rust toolchain (`edition = 2024`, verified on Rust 1.93.0)
- Local DBeaver installation with saved connections

#### Build & Test

```powershell
# Run all unit tests and privacy/stdio end-to-end tests (uses synthetic temp workspaces; never reads your real DBeaverData)
cargo test

# Build the optimized standalone release executable
cargo build --release
```

Output binary:
- Windows: `target\release\dbeaver-mcp-rs.exe`
- Linux / macOS: `target/release/dbeaver-mcp-rs`

### Cutting a New Release (GitHub Actions)

GitHub Actions automatically tests on Windows, Linux, and macOS, builds all 4 release archives, generates `SHA256SUMS.txt`, and publishes a GitHub Release whenever a semver tag (`v*`) is pushed:

```powershell
git tag v0.1.0
git push origin v0.1.0
```

You can also trigger the **Release** workflow manually from the repository's **Actions** tab (`workflow_dispatch`).

---

## Configuring AI Tools

### Antigravity

Edit `~/.gemini/config/mcp_config.json` (on Windows: `C:\Users\<user>\.gemini\config\mcp_config.json`):

```json
{
  "mcpServers": {
    "dbeaver-mcp": {
      "command": "D:\\projects\\dbeaver-mcp-rs\\target\\release\\dbeaver-mcp-rs.exe"
    }
  }
}
```

Optionally restrict exposed connections, tune masking, or point to an isolated workspace via `env`:

```json
{
  "mcpServers": {
    "dbeaver-mcp": {
      "command": "D:\\projects\\dbeaver-mcp-rs\\target\\release\\dbeaver-mcp-rs.exe",
      "env": {
        "DBEAVERMCP_ALLOWED_CONNECTIONS": "dev-mysql,test-pg",
        "DBEAVERMCP_QUERY_TIMEOUT_SECONDS": "15",
        "DBEAVERMCP_MASKING_MODE": "standard",
        "DBEAVERMCP_MASKING_EXTRA_COLUMNS": "salary,tax_no"
      }
    }
  }
}
```

### Cursor

Add the same `mcpServers` entry to `~/.cursor/mcp.json`.

### Claude Code

```powershell
claude mcp add --scope user --transport stdio dbeaver-mcp -- "D:\projects\dbeaver-mcp-rs\target\release\dbeaver-mcp-rs.exe"
```

### Codex CLI

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.dbeaver-mcp]
command = 'D:\projects\dbeaver-mcp-rs\target\release\dbeaver-mcp-rs.exe'
```

---

## MCP Tools

### `list_available_connections`

Takes no arguments. Reads the DBeaver workspace dynamically on each call (no server restart needed when connections change) and returns privacy-safe metadata only:

| Field | Meaning |
|---|---|
| `connectionName` | Unique identifier to pass to `execute_read_only_query` |
| `project` | DBeaver project name |
| `name` | Connection display name in DBeaver |
| `dbType` | `postgresql`, `mysql`, or `unsupported` |
| `available` | Whether the connection can be queried |
| `unavailableReason` | Present only when unavailable: `CREDENTIALS_NOT_SAVED`, `UNSUPPORTED_DATABASE`, `SSH_CREDENTIALS_NOT_SAVED`, `SSH_KEY_NOT_FOUND`, `SSH_AGENT_NOT_FOUND`, or `INVALID_CONFIGURATION` |

### `execute_read_only_query`

| Argument | Required | Default | Meaning |
|---|---|---|---|
| `connectionName` | Yes | — | A `connectionName` returned by `list_available_connections` |
| `statements` | Yes | — | List of SQL statements, **one statement per item**, run in order (default max 50) |
| `timeoutInSeconds` | No | `30` | Whole-call timeout in seconds, including connecting (`1..=configured max`) |
| `maxRows` | No | `200` | Maximum rows returned per statement (`1..=5000`) |

Returns compact JSON with one result per statement (a failing statement does not abort subsequent statements). When sensitive data masking modifies any cell, `maskedValues` reports how many cells were masked:

```json
{
  "results": [
    {
      "columns": ["id", "phone", "email", "status"],
      "rows": [
        [1, "138****5678", "a***@example.com", "PAID"],
        [2, "139****4321", "b***@example.com", "PENDING"]
      ],
      "truncated": true,
      "rowLimit": 2,
      "maskedValues": 4
    },
    {
      "error": {
        "kind": "REJECTED",
        "message": "statement must start with one of [SELECT, WITH, EXPLAIN, SHOW, VALUES, DESCRIBE, DESC]; found 'DELETE'",
        "rejectedBy": "LEXICAL"
      }
    }
  ]
}
```

---

## Configuration

Every option can be set via an environment variable or a `--key=value` CLI flag (CLI flags override environment variables):

| Environment Variable | CLI Flag | Default | Meaning |
|---|---|---|---|
| `DBEAVERMCP_DBEAVER_WORKSPACE_DIR` | `--dbeavermcp.dbeaver.workspace-dir` / `--workspace-dir` | Standard DBeaver `workspace6` | DBeaver workspace path (`%APPDATA%\DBeaverData\workspace6` on Windows) |
| `DBEAVERMCP_ALLOWED_CONNECTIONS` | `--allowed-connections` | *(unset = all)* | Comma-separated allowlist (matches `connectionName`, `name`, or `project/name`) |
| `DBEAVERMCP_DENIED_CONNECTIONS` | `--denied-connections` | *(empty)* | Comma-separated denylist (takes precedence over allowlist) |
| `DBEAVERMCP_QUERY_DEFAULT_MAX_ROWS` | `--dbeavermcp.query.default-max-rows` | `200` | Default `maxRows` when omitted |
| `DBEAVERMCP_QUERY_MAX_ROWS_CEILING` | `--dbeavermcp.query.max-rows-ceiling` | `5000` | Maximum `maxRows` accepted |
| `DBEAVERMCP_QUERY_TIMEOUT_SECONDS` | `--dbeavermcp.query.timeout-seconds` | `30` | Default and maximum whole-call timeout (seconds) |
| `DBEAVERMCP_SSH_CONNECT_TIMEOUT_SECONDS` | `--dbeavermcp.ssh.connect-timeout-seconds` | `15` | Connect/auth timeout per SSH hop (seconds) |
| `DBEAVERMCP_MASKING_MODE` | `--dbeavermcp.masking.mode` / `--masking-mode` | `standard` | Sensitive data masking mode: `standard`, `strict`, or `off` |
| `DBEAVERMCP_MASKING_EXTRA_COLUMNS` | `--dbeavermcp.masking.extra-columns` / `--masking-extra-columns` | *(empty)* | Comma-separated additional column names/substrings to redact as `[REDACTED]` |
| `DBEAVERMCP_MASKING_ALLOW_COLUMNS` | `--dbeavermcp.masking.allow-columns` / `--masking-allow-columns` | *(empty)* | Comma-separated column names explicitly exempted from masking |
| `DBEAVERMCP_MASKING_EXTRA_REGEX` | `--dbeavermcp.masking.extra-regex` / `--masking-extra-regex` | *(empty)* | Custom regex pattern(s) (separated by `;;`) to redact in string values |
| `DBEAVERMCP_QUERY_MAX_STATEMENTS` | `--dbeavermcp.query.max-statements` | `50` | Maximum statements per call |
| `DBEAVERMCP_QUERY_MAX_VALUE_LENGTH` | `--dbeavermcp.query.max-value-length` | `65536` | Max characters (or bytes before Base64) kept per cell |

---

## Project Structure

```text
dbeaver-mcp-rs/
├── .github/workflows/
│   ├── ci.yml                # Cross-platform CI (Windows / Linux / macOS)
│   └── release.yml           # Automated 4-platform GitHub Releases + SHA256SUMS.txt
├── Cargo.toml
├── README.md                 # English documentation
├── README.zh-CN.md           # Simplified Chinese documentation
├── src/
│   ├── main.rs               # Entrypoint: loads config and runs the MCP stdio server
│   ├── config.rs             # Env var / CLI flag parsing, allowlist/denylist & masking config
│   ├── masking.rs            # Query-result sensitive data masker (column + value + JSON rules)
│   ├── redact.rs             # Error secret redactor (URLs, passwords, hosts, IPs, local paths)
│   ├── dbeaver/
│   │   ├── crypto.rs         # DBeaver credentials-config.json AES-128-CBC decryption
│   │   ├── url.rs            # PostgreSQL / MySQL JDBC URL parser & SSL mode mapping
│   │   └── workspace.rs      # Multi-project scanner, disambiguation & privacy-safe listings
│   ├── guard/
│   │   ├── lexical.rs        # Layer 1 lexical scanner (single-statement & comment guard)
│   │   ├── syntax.rs         # Layer 2 sqlparser AST read-only visitor
│   │   └── dialects.rs       # PostgreSQL / MySQL forbidden function registries
│   ├── db/
│   │   ├── postgres.rs       # Pure-Rust PostgreSQL read-only executor & value decoder
│   │   ├── mysql.rs          # Pure-Rust MySQL read-only executor (with text-protocol fallback)
│   │   └── value.rs          # Char/byte truncation & exact Decimal JSON formatting
│   ├── ssh/
│   │   └── mod.rs            # Pure-Rust single/multi-hop SSH tunnel (`127.0.0.1:0` forwarder)
│   └── mcp/
│       └── mod.rs            # MCP JSON-RPC 2.0 stdio transport & tool handlers
└── tests/
    ├── mcp_privacy_e2e.rs    # Privacy zero-leak & real-binary stdio E2E test suite
    └── ssh_tunnel_e2e.rs     # In-process SSH single-hop & multi-hop forwarding E2E tests
```

---

## Credits & License

- Inspired by [FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp), [dbeaver-config](https://github.com/FelipeFlohr/dbeaver-config), and [dbpeek](https://github.com/FelipeFlohr/dbpeek).
- Licensed under the [MIT License](LICENSE).
