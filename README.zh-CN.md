# dbeaver-mcp-rs

[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.yjgoo%2Fdbeaver--mcp--rs-2563EB?logo=modelcontextprotocol&logoColor=white)](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.yjgoo%2Fdbeaver-mcp-rs/versions/latest)
[![Release](https://img.shields.io/github/v/release/yjgoo/dbeaver-mcp-rs?logo=github)](https://github.com/yjgoo/dbeaver-mcp-rs/releases)
[![CI](https://github.com/yjgoo/dbeaver-mcp-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/yjgoo/dbeaver-mcp-rs/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2024-DEA584?logo=rust&logoColor=black)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-555555)](https://github.com/yjgoo/dbeaver-mcp-rs/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E)](LICENSE)

[English](README.md) | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | [Русский](README.ru.md) | **简体中文**

> **`rs` = Rust & Security** — 一个面向隐私与安全优先设计的 Rust [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) Server，让 AI 工具复用你本地 [DBeaver](https://dbeaver.io/) 中已配置的连接执行严格**只读 SQL** —— **原生支持** PostgreSQL、MySQL/MariaDB、Oracle、SQL Server 与 SQLite，并通过**通用 JDBC Bridge** 扩展支持达梦（DM8）、人大金仓（KingbaseES）、OceanBase、TiDB、ClickHouse、StarRocks、DuckDB、DB2 等几乎全部 DBeaver 数据库（含多跳 SSH 隧道），同时**绝不向大模型暴露连接串、凭据，并对查询结果中的敏感数据自动脱敏**。

灵感源自 [FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp)，采用 **Rust 混合架构** 从零重构：五大主流数据库使用纯 Rust 原生驱动（毫秒级冷启动、零 JVM/OCI 依赖）；其余数据库按需调用内嵌的 15 KB 零依赖 JDBC 微型 Worker，直接复用本机 DBeaver 自带 JRE 与 `drivers.xml` 驱动包，Rust 始终作为唯一的安全与隐私网关。

---

## 在 AI Agent 中一键安装

如果你正在使用 **Claude Code**、**Codex**、**Antigravity** 或 **Cursor** 等 AI Agent，只需直接发送下面这句话：

```text
帮我安装 https://github.com/yjgoo/dbeaver-mcp-rs
```

Agent 会自动从 [Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases) 下载匹配当前系统的预编译二进制、校验 `SHA256SUMS.txt`，并将其写入对应客户端的 MCP 配置。如需手动安装，请参见 [快速开始](#快速开始) 与 [接入 AI 工具](#接入-ai-工具)。

---

## 为什么是 `Rust & Security`？

| 维度 | 传统方案 / 原版工具 | `dbeaver-mcp-rs` (**Rust & Security**) |
|---|---|---|
| **连接列表暴露范围** | 返回完整 JDBC `url`（若 URL 内嵌密码或内网域名/IP，会原样进入大模型上下文） | **结构级零泄露**：`ConnectionListing` 仅包含 `connectionName`、`project`、`name`、`dbType`、`available` 及固定枚举 `unavailableReason`，编译期即不存在 `url` / `host` / `port` / `password` 字段 |
| **报错信息隐私** | 驱动连接报错常回显 `user@ip`、JDBC URL 或本地路径 | **全链路脱敏器 (`Redactor`)**：返回前自动剥离原始 URL、明文与 URL 编码密码、主机名、`IP:port`、用户名、认证报错片段及 `DBeaverData` / SSH 私钥本地路径 |
| **查询结果数据隐私** | 将数据库行中的个人信息、密钥、Token 原样发给大模型 | **自动敏感数据脱敏 (`DataMasker`)**：默认开启（`standard` 模式），自动脱敏密钥/PII 列、通过校验位验证的身份证与银行卡、手机号、邮箱、API Key、JWT、私钥块以及嵌套 JSON 字段 |
| **凭据处理** | 仅解密密码文件 | 内存解密 `credentials-config.json`（AES-128-CBC），并兼容解析 JDBC URL 中内嵌的凭据；核心结构体自定义 `Debug` 全量 `[REDACTED]`，零凭据日志 |
| **只读安全护栏** | 4 层只读保护 | 完整 **4 层只读保护**，额外拦截 MySQL `/*!...*/` 可执行注释、`INTO OUTFILE/DUMPFILE`、`:=` 会话变量赋值、`SHOW VARIABLES` 与 100+ 危险函数 |
| **连接范围控制** | 暴露工作区全部连接 | 支持 `DBEAVERMCP_ALLOWED_CONNECTIONS` / `DBEAVERMCP_DENIED_CONNECTIONS` 白名单与黑名单精细管控 |
| **运行时与体积** | ~90 MB（含捆绑 JRE），默认 256 MB 堆上限 | **单个原生二进制（~20 MB）** —— PostgreSQL/MySQL/Oracle/SQL Server/SQLite 零 JVM 运行；其他 JDBC 数据库自动复用 DBeaver 自带 JRE |

---

## 支持的数据库与连接方式

| 类型 | 执行引擎 | 传输加密 | 说明 |
|---|---|---|---|
| **PostgreSQL** | **原生 Rust** (`sqlx`) | `rustls`（`sslmode=disable/allow/prefer/require/verify-ca/verify-full`） | 强制 `default_transaction_read_only=on`、`BEGIN TRANSACTION READ ONLY` 与 `SET LOCAL statement_timeout` |
| **MySQL / MariaDB** | **原生 Rust** (`sqlx`) | `rustls`（`sslMode`、`useSSL`） | 强制 `SET SESSION TRANSACTION READ ONLY` 与 `START TRANSACTION READ ONLY`；对 `SHOW`/`DESCRIBE`/`EXPLAIN` 自动走文本协议，规避 MySQL `ER_UNSUPPORTED_PS (1295)` |
| **Oracle** | **原生 Rust** (`oracle-rs`) | `rustls`（`TCPS` / `ssl=true`） | 纯 Rust TNS/TTC 瘦驱动（**无需安装 Oracle Instant Client / OCI**）；支持 Service Name、SID 与 TNS 描述符；强制 `SET TRANSACTION READ ONLY`、有界 LOB 读取与 `ROLLBACK` |
| **SQL Server** | **原生 Rust** (`tiberius`) | `rustls`（TDS 7.4 / TDS 8.0 `encrypt=strict`、`trustServerCertificate`） | 纯 Rust TDS 驱动；强制 `ApplicationIntent=ReadOnly`、`SET ROWCOUNT`、`BEGIN TRANSACTION` + `ROLLBACK`，支持命名实例（`host\SQLEXPRESS`）与 `jtds` URL |
| **SQLite** | **原生 Rust** (`sqlx`) | 本地文件 | 以 OS/库级 `SQLITE_OPEN_READONLY` + `PRAGMA query_only = ON` + `BEGIN`/`ROLLBACK` 打开，无需保存密码，本地文件路径绝不泄露给大模型 |
| **其他 DBeaver JDBC 数据库** *（达梦 DM8、人大金仓 KingbaseES、OceanBase、TiDB、ClickHouse、StarRocks、DuckDB、DB2 等）* | **通用 JDBC Bridge** *（混合引擎）* | 由 JDBC 驱动处理 | 直接复用 DBeaver 自带 JRE 与 `drivers.xml` 已下载 JAR（也支持 `databases/<provider>/` 放入驱动与声明式 `dialect.json`）；SQL 护栏、SSH 隧道、报错脱敏与结果 PII 脱敏均由 Rust 统一兜底 |
| **SSH 隧道连接** | **原生 Rust** (`russh`) | 纯 Rust `russh`（`ring`） | 同时支持原生引擎与 JDBC Bridge：密码、`keyboard-interactive`、私钥文件/内嵌密钥（OpenSSH/PEM/PKCS#8/PuTTY `.ppk`）、SSH Agent（`SSH_AUTH_SOCK`、Windows OpenSSH Agent、Pageant）与多跳跳板机 |

---

## 安全架构

### 1. 结构级零连接泄露（Privacy by Construction）

- **最小暴露输出**：`list_available_connections` 仅向大模型返回连接标识与可用状态：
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
- **多项目同名消歧**：与 DBeaver 工作区规范一致：
  - 连接名全局唯一 → `<name>`
  - 跨项目重名 → `<project>/<name>`
  - 同项目重名 → `<project>/<name> [<id>]`
- **报错全量脱敏**：任何建连、认证或 SQL 执行报错在离开进程前都经过 `Redactor::scrub` 清洗，剥离已注册的 URL、凭据、主机、用户名及私钥路径，并用正则兜底清理 `jdbc:...`、原生 URI、`password=...`、`for user '...'@'...'`、`IP:port` 与本地路径。

### 2. 四层只读 SQL 护栏

每条 SQL 语句在返回结果前都必须依次通过四道防线：

1. **词法护栏（Lexical Guard）**：
   - 仅允许单条语句（至多允许末尾一个 `;`，拦截多语句注入）。
   - 拦截未闭合字符串/标识符/注释、嵌套块注释（`/* /* ... */ */`）、`//` 歧义、MySQL 可执行条件注释（`/*!50000 ... */`）。
   - 首关键字必须为 `SELECT`、`WITH`、`EXPLAIN`、`SHOW`、`VALUES`、`DESCRIBE` 或 `DESC`。
2. **语法树护栏（AST Syntax Guard，基于 `sqlparser`）**：
   - 按数据库类型选用 `PostgreSqlDialect` / `MySqlDialect` / `MsSqlDialect` / `SQLiteDialect` / `GenericDialect` 解析，并递归审查语句、表达式与表值函数。
   - 拦截一切 DML/DDL/事务/权限/会话修改语句及改写型 CTE（如 `WITH d AS (DELETE ... RETURNING *) SELECT * FROM d`）。
   - 拦截加锁子句（`FOR UPDATE`、`FOR SHARE`、`LOCK IN SHARE MODE`）、SQL Server 表级锁提示（`WITH (UPDLOCK / XLOCK / HOLDLOCK / TABLOCKX / SERIALIZABLE)`）、`SELECT ... INTO` / `INTO OUTFILE` / `INTO DUMPFILE`、MySQL `:=` 变量赋值、`NEXTVAL` 与 `SHOW VARIABLES`。
   - 拦截方言危险标量函数与表值函数（含带 schema 限定名的调用如 `pg_catalog.pg_read_file`）：
     - **PostgreSQL**：100+ 危险函数，含 `pg_read_file`、`pg_terminate_backend`、`dblink*`、`lo_*`、`set_config`、`current_setting`、`pg_advisory_lock*`、`query_to_xml*`、`pg_sleep*`、`nextval`、`setval` 等。
     - **MySQL**：`load_file`、`get_lock`、`release_lock`、`release_all_locks`、`is_free_lock`、`is_used_lock`、`sleep`、`benchmark`、`sys_exec`、`sys_eval` 及复制/GTID 等待函数。
     - **Oracle**：60+ 危险内置包与函数，含 `utl_http.*`、`utl_tcp.*`、`utl_smtp.*`、`utl_file.*`、`utl_inaddr.*`、`dbms_sql.*`、`dbms_xmlgen.*`、`dbms_xmlstore.*`、`dbms_lock.*`、`dbms_pipe.*`、`dbms_aq.*`、`dbms_ldap.*`、`dbms_java.*`、`dbms_cloud.*`、`apex_web_service.*`、`bfilename`、`httpuritype` 等。
     - **SQL Server**：`OPENROWSET`、`OPENDATASOURCE`、`OPENQUERY`、`xp_*`、`sp_oa*`、`sp_configure`、`sp_executesql`、`fn_dblog`、`fn_get_audit_file`、`fn_xe_file_target_read_file`、`WAITFOR` 等。
     - **SQLite**：`load_extension`、`fts3_tokenizer`、`readfile`、`writefile`、`edit`、`sqlar_*`（且 `PRAGMA` / `ATTACH` / `VACUUM` 在词法层即被拦截）。
     - **通用 JDBC**：内置跨库高危函数黑名单 + 达梦/人大金仓/ClickHouse/DuckDB 默认高危函数表 + `dialect.json` 自定义 `forbiddenFunctions`。
3. **数据库层只读事务**：
   - **PostgreSQL**：启动参数强制 `default_transaction_read_only=on`，每条语句执行 `BEGIN TRANSACTION READ ONLY` 与 `SET LOCAL statement_timeout`。
   - **MySQL**：会话级 `SET SESSION TRANSACTION READ ONLY`、每条语句 `START TRANSACTION READ ONLY` 与尽力而为的 `SET SESSION max_execution_time`。
   - **Oracle**：每条语句强制执行 `SET TRANSACTION READ ONLY`（词法层支持 `q'[...]'` 替代引号，LOB 读取自动限流截断）。
   - **SQL Server**：TDS `ApplicationIntent=ReadOnly`、显式 `BEGIN TRANSACTION` 与服务端 `SET ROWCOUNT <maxRows+1>`。
   - **SQLite**：底层 `SQLITE_OPEN_READONLY`（`read_only(true)`、`create_if_missing(false)`）叠加 `PRAGMA query_only = ON`。
   - **通用 JDBC Bridge**：`conn.setReadOnly(true)`、`conn.setAutoCommit(false)`、可选 `dialect.json` `readOnlyTransactionSql`、`stmt.setMaxRows`、`stmt.setQueryTimeout` 与有界 `Blob`/`Clob` 读取。
4. **强制回滚与资源上限**：
   - 每次调用独立建连，每条语句结束后无条件 `ROLLBACK`，调用结束立即关闭连接。
   - 严格执行整次调用超时（默认 30s）、行数上限（默认 200，上限 5000）与单单元格截断（默认 65,536 字符或 Base64 前原始字节）。

### 3. 通用 JDBC Bridge 与 `databases/` 声明式扩展

对于五大原生引擎之外的数据库（如达梦 DM8、人大金仓 KingbaseES、OceanBase、TiDB、ClickHouse、StarRocks、DuckDB、DB2、Firebird 等），`dbeaver-mcp-rs` 按需拉起内嵌的 15 KB 零依赖 Java 17+ 微型 Worker（`jdbc-bridge.jar`）：

- **零额外安装**：自动发现本机 DBeaver 自带的 JRE（依次回退 `JAVA_HOME` / `PATH`），自动解析 DBeaver `drivers.xml` 中的驱动类与已下载 JAR（`${drivers_home}` / `${dbeaver_home}`）。
- **凭据管道隔离**：JDBC URL 与账号密码**仅通过标准输入（stdin）JSON 管道**传递给子进程，绝不出现在命令行参数或环境变量中；所有报错经 Rust `Redactor` 清洗，所有结果行经 Rust `DataMasker` 脱敏。
- **可选插件目录（`databases/`）**：支持将自定义 JDBC 驱动 JAR 与**纯声明式 `dialect.json`**（杜绝 Groovy 等任意脚本执行风险）放入 `<可执行文件目录>/databases/<provider>/` 或 `<provider>/<driver>/`（或通过 `DBEAVERMCP_DATABASES_DIR` 指定）：
  ```json
  {
    "driverClass": "dm.jdbc.driver.DmDriver",
    "forbiddenFunctions": ["sf_set_para_value", "custom_danger_fn"],
    "readOnlyTransactionSql": "SET TRANSACTION READ ONLY",
    "connectionProperties": { "loginTimeout": "10" }
  }
  ```

### 4. 隐私安全的 SSH 隧道

自动读取并复用 DBeaver 连接中的 **SSH** 标签配置：

- **多种认证方式**：密码认证（自动兼容 `keyboard-interactive` 回退）、私钥文件或内嵌私钥（OpenSSH Ed25519/RSA/ECDSA、PEM、PKCS#8、PuTTY `.ppk`，含带口令解密）、以及 SSH Agent（`SSH_AUTH_SOCK`、Windows OpenSSH Agent `\\.\pipe\openssh-ssh-agent`、Pageant）。
- **多跳跳板机链**：按 DBeaver 配置顺序依次转发（`jumpServer0` → `jumpServer1` → ... → 最终跳板机 → 目标数据库），支持 `remoteHost` / `remotePort` 覆盖。
- **仅回环监听 & 绝不降级直连**：每次调用独立在 `127.0.0.1` 随机端口建立隧道并在结束前关闭；SSH 隧道建连失败时**绝不降级直连数据库**。
- **零泄露报错**：SSH 报错仅输出跳数与错误类别（如 `SSH hop 1: authentication failed`），绝不泄露跳板机地址、账号、口令或私钥路径。
- **主机密钥策略**：与 DBeaver 默认行为一致（自动接受 SSH 主机密钥）。

### 5. 查询结果敏感数据自动脱敏

默认开启（`DBEAVERMCP_MASKING_MODE=standard`），`execute_read_only_query` 返回的每个单元格离开进程前都会经过双层脱敏引擎处理：

- **第一层：列名感知脱敏**（兼容 `snake_case`、`camelCase`、表前缀与中文列别名，自动跳过 `_at`、`_count`、`_verified`、`is_*` 等元数据列）：
  - **强敏感凭据**（`password`、`passwd`、`secret`、`api_key`、`access_token`、`private_key`、`cvv`、`salt`、`密码`、`密钥` 等）→ `[REDACTED]`
  - **手机号 / 电话** → `138****5678`
  - **邮箱** → `a***@example.com`
  - **身份证 / 护照**（`11010519491231002X`）→ `1101**********002X`
  - **银行卡 / 账号**（`6222021234567890123`）→ `6222***********0123`
  - **个人实名**（`real_name`、`holder_name`、`姓名` 等，如 `张三丰`）→ `张**`
  - **详细地址**（`上海市浦东新区张江高科技园区88号`）→ 仅保留前 6 位前缀（`上海市浦东新****`）或 `[REDACTED]`
- **第二层：值模式与递归 JSON 脱敏**（即便 SQL 起别名如 `SELECT mobile AS x`，或数据藏在 `JSON`/`JSONB`/`TEXT` 备注里也能精准捕获）：
  - PEM 私钥块、JWT、云/API Key（阿里云 `LTAI...`、`sk-`、`AKIA...`、`ghp_...`、`AIza...`、`Bearer ...`）、连接串、内联 `password=...`
  - 邮箱、中国大陆手机号
  - **带校验位验证**：18 位中国居民身份证（严格校验 GB 11643-1999 / ISO 7064 MOD 11-2 校验码）与银行卡号（Luhn 算法 + 银联/Visa/Mastercard 等卡组织 BIN 前缀校验），避免误伤 18/19 位订单号或雪花 ID
  - 递归扫描原生 `JSON`/`JSONB` 以及存放在 `TEXT`/`VARCHAR` 中的 JSON 字符串的键名与键值
- **模式与自定义扩展**：
  - `standard` *（默认）*：启用上述全部规则
  - `strict`：额外脱敏 `username` / `nickname` / `ip` 列以及文本中的 IPv4 地址
  - `off`：关闭查询结果脱敏
  - 支持 `DBEAVERMCP_MASKING_EXTRA_COLUMNS`（自定义脱敏列）、`DBEAVERMCP_MASKING_ALLOW_COLUMNS`（白名单豁免列）和 `DBEAVERMCP_MASKING_EXTRA_REGEX`（自定义正则）。发生脱敏时结果会自动附带 `"maskedValues": <数量>`。

### 6. 安全边界说明

任何应用层护栏都不能替代数据库本身的权限隔离：

- **数据库账号权限**：最根本的保障是在数据库中为 AI 配置**仅有 `SELECT` 权限的只读账号**。
- **有副作用的自定义函数（UDF）**：无法通过静态黑名单穷举所有自定义写副作用函数，请勿向只读账号授予其 `EXECUTE` 权限。
- **非标准敏感业务字段**：内置脱敏覆盖常见 PII、金融账号与密钥，业务特有的敏感字段建议通过 `DBEAVERMCP_MASKING_EXTRA_COLUMNS` / `DBEAVERMCP_MASKING_EXTRA_REGEX` 补充配置。
- **连接显示名称**：如果你在 DBeaver 里把连接显示名称直接命名成了数据库域名，建议在 DBeaver 里重命名为友好别名（如 `rds-prod`）。

---

## 快速开始

### 方式一：直接下载预编译包（推荐）

前往 [Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases) 页面下载对应平台的归档包：

- Windows x64：`dbeaver-mcp-rs-<version>-windows-x64.zip`
- Linux x64：`dbeaver-mcp-rs-<version>-linux-x64.tar.gz`
- macOS Apple Silicon (ARM64)：`dbeaver-mcp-rs-<version>-macos-arm64.tar.gz`
- macOS Intel (x64)：`dbeaver-mcp-rs-<version>-macos-x64.tar.gz`

每次发布均附带 `SHA256SUMS.txt` 校验文件。解压后将 AI 工具配置指向其中的 `dbeaver-mcp-rs.exe`（Windows）或 `dbeaver-mcp-rs`（Linux/macOS）即可。

### 方式二：从源码编译

#### 环境要求
- Rust 工具链（`edition = 2024`，已在 Rust 1.93.0 验证）
- 本机已安装并配置好连接的 DBeaver

#### 编译与测试

```powershell
# 运行全部单元测试、隐私测试与进程内 SSH 隧道端到端测试（均使用临时合成工作区，不读取真实 DBeaverData）
cargo test

# 编译优化后的单文件 Release 可执行程序
cargo build --release
```

编译产物位于：
- Windows：`target\release\dbeaver-mcp-rs.exe`
- Linux / macOS：`target/release/dbeaver-mcp-rs`

### 通过 GitHub Actions 自动发版

推送任意 `v*` 语义化版本标签即可自动触发三端测试、四平台编译打包、生成 `SHA256SUMS.txt` 并发布到 GitHub Releases：

```powershell
git tag -a v0.4.0 -m "Release v0.4.0"
git push origin v0.4.0
```

也可以在仓库的 **Actions → Release → Run workflow** 中手动触发发布。

---

## 接入 AI 工具

### Antigravity

编辑 `~/.gemini/config/mcp_config.json`（Windows 为 `C:\Users\<user>\.gemini\config\mcp_config.json`）：

```json
{
  "mcpServers": {
    "dbeaver-mcp": {
      "command": "D:\\projects\\dbeaver-mcp-rs\\target\\release\\dbeaver-mcp-rs.exe"
    }
  }
}
```

如需限制允许访问的连接、调整脱敏策略或指向独立隔离的 DBeaver 工作区，可通过 `env` 配置：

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

将相同的 `mcpServers` 配置写入 `~/.cursor/mcp.json`。

### Claude Code

```powershell
claude mcp add --scope user --transport stdio dbeaver-mcp -- "D:\projects\dbeaver-mcp-rs\target\release\dbeaver-mcp-rs.exe"
```

### Codex CLI

添加到 `~/.codex/config.toml`：

```toml
[mcp_servers.dbeaver-mcp]
command = 'D:\projects\dbeaver-mcp-rs\target\release\dbeaver-mcp-rs.exe'
```

---

## MCP 工具说明

### `list_available_connections`

无需参数。每次调用实时扫描 DBeaver 工作区（增删改连接无需重启 MCP Server），仅返回隐私安全的连接元数据：

| 字段 | 说明 |
|---|---|
| `connectionName` | 传给 `execute_read_only_query` 的唯一连接名称 |
| `project` | 所属 DBeaver 项目名 |
| `name` | DBeaver 中的连接显示名称 |
| `dbType` | `postgresql`、`mysql`、`oracle`、`sqlserver`、`sqlite`、`jdbc` 或 `unsupported` |
| `available` | 当前是否可查询 |
| `unavailableReason` | 仅不可用时出现：`CREDENTIALS_NOT_SAVED`、`UNSUPPORTED_DATABASE`、`DRIVER_NOT_FOUND`、`JAVA_NOT_FOUND`、`SSH_CREDENTIALS_NOT_SAVED`、`SSH_KEY_NOT_FOUND`、`SSH_AGENT_NOT_FOUND` 或 `INVALID_CONFIGURATION` |

### `execute_read_only_query`

| 参数 | 必填 | 默认值 | 说明 |
|---|---|---|---|
| `connectionName` | 是 | — | 来自 `list_available_connections` 的连接标识 |
| `statements` | 是 | — | SQL 语句列表，**每项一条语句**，按顺序执行（默认上限 50 条） |
| `timeoutInSeconds` | 否 | `30` | 整次调用超时秒数（含 SSH 与 DB 建连，范围 `1..=配置上限`） |
| `maxRows` | 否 | `200` | 每条语句最多返回行数（范围 `1..=5000`） |

返回紧凑 JSON（单条语句失败不会中断同批次后续语句）；触发脱敏时附带 `maskedValues` 统计：

```json
{
  "results": [
    {
      "columns": ["id", "real_name", "phone", "id_card", "status"],
      "rows": [
        [1, "张**", "138****5678", "1101**********002X", "PAID"],
        [2, "李*", "139****4321", "3101**********5678", "PENDING"]
      ],
      "truncated": true,
      "rowLimit": 2,
      "maskedValues": 6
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

## 配置项（环境变量 & 启动参数）

所有配置项同时支持环境变量与 `--key=value` CLI 参数（CLI 参数优先级高于环境变量）：

| 环境变量 | CLI 参数 | 默认值 | 说明 |
|---|---|---|---|
| `DBEAVERMCP_DBEAVER_WORKSPACE_DIR` | `--dbeavermcp.dbeaver.workspace-dir` / `--workspace-dir` | 系统默认 DBeaver `workspace6` | DBeaver 工作区路径（Windows 默认 `%APPDATA%\DBeaverData\workspace6`） |
| `DBEAVERMCP_ALLOWED_CONNECTIONS` | `--allowed-connections` | *(不限)* | 逗号分隔的连接白名单（匹配 `connectionName`、`name` 或 `project/name`） |
| `DBEAVERMCP_DENIED_CONNECTIONS` | `--denied-connections` | *(空)* | 逗号分隔的连接黑名单（优先级高于白名单） |
| `DBEAVERMCP_QUERY_DEFAULT_MAX_ROWS` | `--dbeavermcp.query.default-max-rows` | `200` | 未传 `maxRows` 时的默认行数上限 |
| `DBEAVERMCP_QUERY_MAX_ROWS_CEILING` | `--dbeavermcp.query.max-rows-ceiling` | `5000` | 允许请求的最大 `maxRows` |
| `DBEAVERMCP_QUERY_TIMEOUT_SECONDS` | `--dbeavermcp.query.timeout-seconds` | `30` | 默认且最大的整次调用超时（秒） |
| `DBEAVERMCP_SSH_CONNECT_TIMEOUT_SECONDS` | `--dbeavermcp.ssh.connect-timeout-seconds` | `15` | 每一跳 SSH 建连/认证超时（秒） |
| `DBEAVERMCP_MASKING_MODE` | `--dbeavermcp.masking.mode` / `--masking-mode` | `standard` | 敏感数据脱敏模式：`standard`、`strict` 或 `off` |
| `DBEAVERMCP_MASKING_EXTRA_COLUMNS` | `--dbeavermcp.masking.extra-columns` / `--masking-extra-columns` | *(空)* | 逗号分隔的额外脱敏列名/子串（全量替换为 `[REDACTED]`） |
| `DBEAVERMCP_MASKING_ALLOW_COLUMNS` | `--dbeavermcp.masking.allow-columns` / `--masking-allow-columns` | *(空)* | 逗号分隔的豁免列名（跳过脱敏） |
| `DBEAVERMCP_MASKING_EXTRA_REGEX` | `--dbeavermcp.masking.extra-regex` / `--masking-extra-regex` | *(空)* | 自定义敏感文本正则（多条用 `;;` 分隔） |
| `DBEAVERMCP_QUERY_MAX_STATEMENTS` | `--dbeavermcp.query.max-statements` | `50` | 单次调用最多执行的语句数 |
| `DBEAVERMCP_QUERY_MAX_VALUE_LENGTH` | `--dbeavermcp.query.max-value-length` | `65536` | 单单元格截断阈值（字符数或 Base64 编码前字节数） |
| `DBEAVERMCP_JDBC_BRIDGE_ENABLED` | `--dbeavermcp.jdbc.enabled` / `--jdbc-bridge-enabled` | `true` | 开启（`true`）或关闭（`false`）面向非原生数据库的通用 JDBC Bridge |
| `DBEAVERMCP_DBEAVER_HOME` | `--dbeavermcp.dbeaver.home` / `--dbeaver-home` | *(自动检测)* | 覆盖 DBeaver 安装目录（用于 `${dbeaver_home}` 与自带 JRE 查找） |
| `DBEAVERMCP_DBEAVER_DRIVERS_HOME` | `--dbeavermcp.dbeaver.drivers-home` / `--dbeaver-drivers-home` | 系统默认 DBeaver `drivers` 目录 | 覆盖 DBeaver 下载 JDBC JAR 的 `${drivers_home}` 路径 |
| `DBEAVERMCP_DBEAVER_DRIVERS_FILE` | `--dbeavermcp.dbeaver.drivers-file` / `--dbeaver-drivers-file` | `<workspace>/.metadata/.config/drivers.xml` | 覆盖 DBeaver `drivers.xml` 文件路径 |
| `DBEAVERMCP_JAVA_PATH` | `--dbeavermcp.java.path` / `--java-path` | *(DBeaver JRE → `JAVA_HOME` → `PATH`)* | 指定通用 JDBC Bridge 使用的 Java 可执行文件路径 |
| `DBEAVERMCP_DATABASES_DIR` | `--dbeavermcp.databases-dir` / `--databases-dir` | `<可执行文件目录>/databases` | 可选插件目录，用于存放 `<provider>[/<driver>]/` 下的驱动 JAR 与声明式 `dialect.json` |

---

## 项目结构

```text
dbeaver-mcp-rs/
├── .github/workflows/
│   ├── ci.yml                # Windows / Linux / macOS 跨平台 CI 测试
│   └── release.yml           # 四平台自动编译打包、SHA256SUMS 与 GitHub Release 发布
├── Cargo.toml
├── README.md                 # 英文文档
├── README.es.md              # 西班牙语文档
├── README.ja.md              # 日语文档
├── README.ko.md              # 韩语文档
├── README.ru.md              # 俄语文档
├── README.zh-CN.md           # 简体中文文档
├── jdbc-bridge/
│   ├── JdbcBridge.java       # 零外部依赖 Java 17+ 微型 JDBC Worker 源码
│   └── jdbc-bridge.jar       # 15 KB 预编译 Worker（编译期内嵌进 Rust 单文件）
├── src/
│   ├── main.rs               # 入口：加载配置并启动 MCP stdio 服务
│   ├── config.rs             # 环境变量 / CLI 参数解析、黑白名单、脱敏与 JDBC 配置
│   ├── masking.rs            # 查询结果敏感数据脱敏引擎（列名 + 值模式 + 递归 JSON）
│   ├── redact.rs             # 报错敏感信息脱敏器（URL / 密码 / 主机 / IP / 本地路径）
│   ├── dbeaver/
│   │   ├── crypto.rs         # DBeaver credentials-config.json AES-128-CBC 解密
│   │   ├── drivers.rs        # DBeaver drivers.xml 解析、JRE 自动发现与 dialect.json 加载
│   │   ├── url.rs            # PostgreSQL / MySQL / Oracle / SQL Server / SQLite URL 解析
│   │   └── workspace.rs      # 多项目扫描、同名消歧与隐私安全 ConnectionListing
│   ├── guard/
│   │   ├── lexical.rs        # Layer 1 词法扫描（单语句、注释、q 引号、[标识符]）
│   │   ├── syntax.rs         # Layer 2 sqlparser AST 递归只读审查（含表值函数与锁提示）
│   │   └── dialects.rs       # 各数据库方言禁用危险函数表
│   ├── db/
│   │   ├── postgres.rs       # PostgreSQL 纯 Rust 只读执行器与类型解码
│   │   ├── mysql.rs          # MySQL 纯 Rust 只读执行器（含文本协议自适应）
│   │   ├── oracle.rs         # Oracle 纯 Rust 只读执行器（Service Name / SID / TNS、有界 LOB）
│   │   ├── sqlserver.rs      # SQL Server 纯 Rust 只读执行器（TDS 7.4/8.0、ApplicationIntent=ReadOnly）
│   │   ├── sqlite.rs         # SQLite 原生只读执行器（SQLITE_OPEN_READONLY + PRAGMA query_only）
│   │   ├── jdbc.rs           # 通用 JDBC Bridge 调度器（stdin JSON 管道 + 超时强杀 + 脱敏）
│   │   └── value.rs          # 字符/字节截断与高精度 Decimal 序列化
│   ├── ssh/
│   │   └── mod.rs            # 纯 Rust 单跳/多跳 SSH 隧道（127.0.0.1:0 本地转发）
│   └── mcp/
│       └── mod.rs            # MCP JSON-RPC 2.0 Stdio 协议与工具处理器
└── tests/
    ├── engines_e2e.rs        # 原生 SQLite、SQL Server 与真实 JVM JDBC Bridge 端到端测试
    ├── mcp_privacy_e2e.rs    # 隐私零泄露测试与真实二进制 stdio 端到端测试
    └── ssh_tunnel_e2e.rs     # 进程内 SSH 单跳与双跳跳板机转发端到端测试
```

---

## 致谢与许可

- 设计灵感与护栏规范参考自 [FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp)、[dbeaver-config](https://github.com/FelipeFlohr/dbeaver-config) 与 [dbpeek](https://github.com/FelipeFlohr/dbpeek)。
- 基于 [MIT License](LICENSE) 开源。
