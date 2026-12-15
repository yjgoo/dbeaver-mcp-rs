# dbeaver-mcp-rs

[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.yjgoo%2Fdbeaver--mcp--rs-2563EB?logo=modelcontextprotocol&logoColor=white)](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.yjgoo%2Fdbeaver-mcp-rs/versions/latest)
[![Release](https://img.shields.io/github/v/release/yjgoo/dbeaver-mcp-rs?logo=github)](https://github.com/yjgoo/dbeaver-mcp-rs/releases)
[![CI](https://github.com/yjgoo/dbeaver-mcp-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/yjgoo/dbeaver-mcp-rs/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2024-DEA584?logo=rust&logoColor=black)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-555555)](https://github.com/yjgoo/dbeaver-mcp-rs/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E)](LICENSE)

[English](README.md) | [Español](README.es.md) | **日本語** | [한국어](README.ko.md) | [Русский](README.ru.md) | [简体中文](README.zh-CN.md)

> **`rs` = Rust & Security** — プライバシーとセキュリティを最優先に設計された Rust 製 [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) サーバーです。ローカルの [DBeaver](https://dbeaver.io/) に保存されたデータベース接続（PostgreSQL、MySQL/MariaDB、Oracle、SQL Server、SQLite を**ネイティブ対応**、さらに Snowflake、IBM DB2、ClickHouse、DuckDB、Firebird、Trino、HiRDB / Symfoware などその他の DBeaver JDBC データベース向けの**汎用 JDBC Bridge** およびマルチホップ SSH トンネルに対応）に対し、AI ツールから厳格な**読み取り専用 SQL**を実行できます。**接続 URL・パスワード・クエリ結果内の個人情報や機密情報を LLM に一切露出しません**。

[FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp) に着想を得て、Rust のハイブリッド設計でゼロから再構築しました。主要 5 データベースは JVM や Oracle Instant Client 不要で瞬時に起動する純 Rust ネイティブドライバで実行し、その他のデータベースは DBeaver 同梱 JRE と `drivers.xml` の JAR をオンデマンドで再利用する 15 KB・依存関係ゼロの JDBC マイクロワーカーで処理します。セキュリティとプライバシーのゲートウェイは常に Rust 側が一元管理します。

---

## AI エージェントでワンクリック導入

**Claude Code**、**Codex**、**Antigravity**、**Cursor** をお使いの場合は、エージェントに次のプロンプトを送るだけです：

```text
https://github.com/yjgoo/dbeaver-mcp-rs をインストールして設定して
```

エージェントが [Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases) から環境に合ったバイナリを取得し、`SHA256SUMS.txt` を検証したうえで MCP 設定に `dbeaver-mcp` を自動登録します。手動で設定する場合は [クイックスタート](#クイックスタート) または [AI ツールの設定](#ai-ツールの設定) をご覧ください。

---

## なぜ `Rust & Security` なのか？

| 観点 | 従来方式 / オリジナル構成 | `dbeaver-mcp-rs` (**Rust & Security**) |
|---|---|---|
| **接続一覧の露出範囲** | 生の JDBC `url` をそのまま返却（URL にパスワードや社内ホスト/IP が含まれると LLM のコンテキストに直接入る） | **構造レベルのゼロリーク (Privacy by Construction)**: `ConnectionListing` は `connectionName`・`project`・`name`・`dbType`・`available` と固定 enum `unavailableReason` のみを含み、`url`・`host`・`port`・`password` フィールド自体が存在しません |
| **エラー出力のプライバシー** | ドライバのエラーに `user@ip` や JDBC URL、ローカルパスが出力されがち | **エンドツーエンド除去 (`Redactor`)**: 応答前に元の URL、平文／URL エンコード済みパスワード、ホスト名、`IP:port`、ユーザー名、ローカル `DBeaverData` や SSH 鍵パスを完全に伏せ字化 |
| **クエリ結果のデータ保護** | DB の行に含まれる個人情報・トークン・機密情報をそのまま LLM へ送信 | **自動機密データマスキング (`DataMasker`)**: 既定で有効（`standard` モード）。パスワード/機密列、マイナンバー、Luhn+BIN 検証済みカード番号（JCB 含む）、電話番号、メール、API キー、JWT、秘密鍵、ネストされた JSON を自動マスク |
| **認証情報の扱い** | 保存済み認証ファイルを復号 | `credentials-config.json`（AES-128-CBC）をメモリ内のみで復号し URL 埋め込み認証情報も透過的に解決。カスタム `Debug` 実装ですべての機密フィールドを `[REDACTED]` 化 |
| **読み取り専用ガード** | 4 層の読み取り専用保護 | **4 層の読み取り専用保護**に加え、MySQL の実行可能コメント（`/*!...*/`）、`INTO OUTFILE/DUMPFILE`、`:=` セッション変数代入、`SHOW VARIABLES`、SQL Server のロックヒント（`WITH (UPDLOCK)`）、100 種以上の危険関数をブロック |
| **アクセス範囲の制限** | ワークスペース内の全接続を公開 | `DBEAVERMCP_ALLOWED_CONNECTIONS` / `DBEAVERMCP_DENIED_CONNECTIONS` で許可・拒否リストを制御可能 |
| **実行サイズと起動速度** | 約 90 MB（JRE 同梱）、既定ヒープ 256 MB | **単一ネイティブバイナリ（約 20 MB）** — PostgreSQL/MySQL/Oracle/SQL Server/SQLite は JVM 不要、その他 JDBC 接続時のみ DBeaver 同梱 JRE を再利用 |

---

## 対応データベース

| データベース | 実行エンジン | TLS | 備考 |
|---|---|---|---|
| **PostgreSQL** | **ネイティブ Rust** (`sqlx`) | `rustls` (`sslmode=disable/allow/prefer/require/verify-ca/verify-full`) | `default_transaction_read_only=on`、`BEGIN TRANSACTION READ ONLY`、`SET LOCAL statement_timeout` を強制 |
| **MySQL / MariaDB** | **ネイティブ Rust** (`sqlx`) | `rustls` (`sslMode`, `useSSL`) | `SET SESSION TRANSACTION READ ONLY` と `START TRANSACTION READ ONLY` を強制。`SHOW`/`DESCRIBE`/`EXPLAIN` は自動的にテキストプロトコルを使用（`ER_UNSUPPORTED_PS 1295` 回避） |
| **Oracle** | **ネイティブ Rust** (`oracle-rs`) | `rustls` (`TCPS` / `ssl=true`) | 純 Rust TNS/TTC シンドライバ（**Oracle Instant Client / OCI 不要**）。Service Name・SID・TNS 記述子に対応。`SET TRANSACTION READ ONLY`・上限付き LOB 読み込み・`ROLLBACK` を強制 |
| **SQL Server** | **ネイティブ Rust** (`tiberius`) | `rustls` (TDS 7.4 / TDS 8.0 `encrypt=strict`, `trustServerCertificate`) | 純 Rust TDS ドライバ。`ApplicationIntent=ReadOnly`、`SET ROWCOUNT`、`BEGIN TRANSACTION` + `ROLLBACK` を適用。名前付きインスタンス（`host\SQLEXPRESS`）および `jtds` URL に対応 |
| **SQLite** | **ネイティブ Rust** (`sqlx`) | ローカルファイル | OS／ライブラリレベルの `SQLITE_OPEN_READONLY` + `PRAGMA query_only = ON` + `BEGIN`/`ROLLBACK` でオープン。保存パスワード不要・ローカルパス非公開 |
| **その他 DBeaver JDBC データベース** *(Snowflake, IBM DB2, ClickHouse, DuckDB, Firebird, Trino, HiRDB, Symfoware 等)* | **汎用 JDBC Bridge** *(ハイブリッド)* | JDBC ドライバ側で管理 | DBeaver 同梱 JRE と `drivers.xml` の JAR を再利用（または `databases/<provider>/` に JAR と宣言型 `dialect.json` を配置）。全 SQL ガード・SSH トンネル・エラー／PII マスキングは Rust が一元管理 |
| **SSH トンネル接続** | **ネイティブ Rust** (`russh`) | 純 Rust `russh` (`ring`) | ネイティブ・JDBC 双方に対応：パスワード、`keyboard-interactive`、秘密鍵（OpenSSH/PEM/PKCS#8/PuTTY `.ppk`）、SSH エージェント（`SSH_AUTH_SOCK`、Windows OpenSSH Agent、Pageant）、多段ジャンプサーバー |

---

## セキュリティアーキテクチャ

### 1. 構造レベルのゼロリーク (Privacy by Construction)

- **最小限の一覧スキーマ**: `list_available_connections` は接続識別子と利用可否のみを返します：
  ```json
  {
    "connections": [
      {
        "connectionName": "billing-staging",
        "project": "General",
        "name": "billing-staging",
        "dbType": "postgresql",
        "available": true
      }
    ]
  }
  ```
- **マルチプロジェクト名の曖昧性解消**: DBeaver の仕様に準拠します：
  - 全体で一意の名前 → `<name>`
  - プロジェクト間で重複 → `<project>/<name>`
  - 同一プロジェクト内で重複 → `<project>/<name> [<id>]`
- **自動エラーサニタイズ**: 接続・認証・クエリ失敗時のエラーはすべて `Redactor::scrub` を通り、URL・パスワード・ホスト・ユーザー名・`IP:port`・ローカルパス（`DBeaverData` や SSH 鍵）が除去されます。

### 2. 4 層の読み取り専用 SQL 保護

すべての SQL 文は結果を返す前に 4 つの独立した防御層を通過します：

1. **字句解析ガード (Lexical Guard)**:
   - 1 要素につき 1 文のみ許可（末尾の `;` は最大 1 つまで除去、複文インジェクションを拒否）。
   - 未閉じの文字列・識別子・コメント、ネストされたブロックコメント（`/* /* ... */ */`）、`//` の曖昧性、MySQL の実行可能条件コメント（`/*!50000 ... */`）を拒否。
   - 先頭キーワードは `SELECT`、`WITH`、`EXPLAIN`、`SHOW`、`VALUES`、`DESCRIBE`、`DESC` のみ許可。
2. **AST 構文ガード (`sqlparser`)**:
   - 各方言（`PostgreSqlDialect` / `MySqlDialect` / `MsSqlDialect` / `SQLiteDialect` / `GenericDialect`）で構文木を構築し、文・式・テーブル値関数を再帰検査。
   - すべての DML/DDL/トランザクション/権限/セッション変更文、およびデータ更新 CTE（例：`WITH d AS (DELETE ... RETURNING *) SELECT * FROM d`）を遮断。
   - ロック句（`FOR UPDATE`、`FOR SHARE`、`LOCK IN SHARE MODE`）、T-SQL テーブルロックヒント（`WITH (UPDLOCK / XLOCK / HOLDLOCK / TABLOCKX / SERIALIZABLE)`）、`SELECT ... INTO` / `INTO OUTFILE` / `INTO DUMPFILE`、MySQL の `:=` 代入、`NEXTVAL`、`SHOW VARIABLES` を遮断。
   - 方言固有の危険なスカラー関数・テーブル値関数（`pg_catalog.pg_read_file` のようなスキーマ修飾呼び出し含む）を遮断：
     - **PostgreSQL**: `pg_read_file`、`pg_terminate_backend`、`dblink*`、`lo_*`、`set_config`、`current_setting`、`pg_advisory_lock*`、`query_to_xml*`、`pg_sleep*`、`nextval`、`setval` など 100 種以上。
     - **MySQL**: `load_file`、`get_lock`、`release_lock`、`release_all_locks`、`is_free_lock`、`is_used_lock`、`sleep`、`benchmark`、`sys_exec`、`sys_eval` およびレプリケーション/GTID 待機関数。
     - **Oracle**: `utl_http.*`、`utl_tcp.*`、`utl_smtp.*`、`utl_file.*`、`dbms_sql.*`、`dbms_xmlgen.*`、`dbms_lock.*`、`dbms_pipe.*`、`dbms_aq.*`、`dbms_java.*`、`bfilename`、`httpuritype` など 60 種以上のパッケージ・関数。
     - **SQL Server**: `OPENROWSET`、`OPENDATASOURCE`、`OPENQUERY`、`xp_*`、`sp_oa*`、`sp_configure`、`sp_executesql`、`fn_dblog`、`fn_get_audit_file`、`WAITFOR`。
     - **SQLite**: `load_extension`、`fts3_tokenizer`、`readfile`、`writefile`、`edit`、`sqlar_*`（`PRAGMA`/`ATTACH`/`VACUUM` は第 1 層で拒否）。
     - **汎用 JDBC**: 共通ブラックリスト + ClickHouse（`url`/`s3`/`remote`/`file`/`executable`）・DuckDB（`read_csv`/`read_parquet`/`glob`/`http_get`）向け既定ルール + `dialect.json` の `forbiddenFunctions`。
3. **データベース層での読み取り専用強制**:
   - **PostgreSQL**: 起動オプション `default_transaction_read_only=on`、文ごとの `BEGIN TRANSACTION READ ONLY`、`SET LOCAL statement_timeout`。
   - **MySQL**: `SET SESSION TRANSACTION READ ONLY`、文ごとの `START TRANSACTION READ ONLY`、`SET SESSION max_execution_time`。
   - **Oracle**: 文ごとの `SET TRANSACTION READ ONLY`（代替引用符 `q'[...]'` 対応および上限付き LOB 読み込み）。
   - **SQL Server**: TDS `ApplicationIntent=ReadOnly`、明示的 `BEGIN TRANSACTION`、サーバー側 `SET ROWCOUNT <maxRows+1>`。
   - **SQLite**: OS／ライブラリレベルの `SQLITE_OPEN_READONLY`（`read_only(true)`、`create_if_missing(false)`）と `PRAGMA query_only = ON`。
   - **汎用 JDBC Bridge**: `conn.setReadOnly(true)`、`conn.setAutoCommit(false)`、任意の `readOnlyTransactionSql`、`stmt.setMaxRows`、`stmt.setQueryTimeout`、上限付き `Blob`/`Clob` 読み込み。
4. **強制ロールバックとリソース上限**:
   - 呼び出しごとに新規接続を開き、各 SQL 実行後に無条件で `ROLLBACK` して接続を閉じます。
   - 呼び出し全体タイムアウト（既定 30 秒）、最大行数（既定 200・上限 5000）、セル単位の切り詰め（既定 65,536 文字または Base64 前バイト数）を強制します。

### 3. 汎用 JDBC Bridge と宣言型 `databases/` 拡張

ネイティブ 5 エンジン以外のデータベース（Snowflake、IBM DB2、ClickHouse、DuckDB、Firebird、Trino 等）では、バイナリ内蔵の 15 KB・依存関係ゼロの Java 17+ マイクロワーカー（`jdbc-bridge.jar`）がオンデマンドで動作します：

- **追加インストール不要**: DBeaver 同梱の JRE を自動検出（`JAVA_HOME` / `PATH` にフォールバック）し、DBeaver の `drivers.xml` から取得済み JDBC JAR（`${drivers_home}` / `${dbeaver_home}`）を読み込みます。
- **厳格な認証情報分離**: JDBC URL と認証情報はコマンドライン引数や環境変数には一切載せず、**stdin の JSON パイプのみ**で受け渡します。エラーは Rust の `Redactor`、結果行は `DataMasker` がすべて処理します。
- **オプションのドロップイン拡張 (`databases/`)**: `<バイナリ配置先>/databases/<provider>/` または `<provider>/<driver>/`（あるいは `DBEAVERMCP_DATABASES_DIR`）にカスタム JAR と**純粋な宣言型 `dialect.json`**（Groovy 等の任意コード実行なし）を配置できます：
  ```json
  {
    "driverClass": "com.ibm.db2.jcc.DB2Driver",
    "forbiddenFunctions": ["custom_internal_udf"],
    "readOnlyTransactionSql": "SET TRANSACTION READ ONLY",
    "connectionProperties": { "loginTimeout": "10" }
  }
  ```

### 4. プライバシー保護付き SSH トンネル

DBeaver 接続の **SSH** タブ設定をそのまま利用できます：

- **認証方式**: パスワード（`keyboard-interactive` フォールバック）、秘密鍵ファイルまたはインライン鍵（OpenSSH Ed25519/RSA/ECDSA、PEM、PKCS#8、PuTTY `.ppk`、パスフレーズ対応）、SSH エージェント（`SSH_AUTH_SOCK`、Windows OpenSSH Agent `\\.\pipe\openssh-ssh-agent`、Pageant）。
- **多段ジャンプサーバー**: DBeaver の設定順（`jumpServer0` → `jumpServer1` → ... → 最終踏み台 → DB）にチェーン転送します。
- **ループバック隔離と直接接続禁止**: 呼び出しごとに `127.0.0.1` の一時ポートのみを開き、完了前に必ず閉じます。SSH トンネル失敗時に**直接接続へフォールバックすることは決してありません**。
- **ゼロリーク SSH エラー**: エラーにはホップ番号（例：`SSH hop 1: authentication failed`）のみを示し、踏み台ホスト・ユーザー名・パスワード・鍵パスは露出しません。

### 5. クエリ結果の自動機密データマスキング

既定で有効（`DBEAVERMCP_MASKING_MODE=standard`）になっており、`execute_read_only_query` の全セルが 2 層のマスキングエンジンを通過します：

- **レイヤー A — カラム名ベース**（`snake_case`・`camelCase`・テーブル修飾・日本語／英語カラム名に対応。`_at`・`_count`・`_verified`・`is_*` 等のメタデータ列は自動除外）：
  - **機密・認証情報**（`パスワード`、`暗証番号`、`秘密鍵`、`トークン`、`password`、`secret`、`api_key`、`access_token`、`private_key`、`cvv` 等）→ `[REDACTED]`
  - **電話番号**（`電話番号`、`携帯電話`、`携帯番号` — 例：`090-1234-5678`）→ `090****5678`
  - **メールアドレス**（`メールアドレス`、`メール`、`email` — 例：`taro.yamada@example.jp`）→ `t***@example.jp`
  - **マイナンバー / パスポート**（`マイナンバー`、`my_number`、`個人番号`、`パスポート` — 例：`1234-5678-9012`）→ `1234******9012`
  - **カード番号 / 銀行口座**（`カード番号`、`クレジットカード`、`口座番号` — 例：JCB `3528-1111-2222-3333`）→ `3528********3333`
  - **氏名 / 名義人**（`氏名`、`本名`、`受取人`、`口座名義` — 例：`山田太郎`）→ `山***`
  - **住所 / 配送先**（`住所`、`所在地`、`配送先` — 例：`東京都渋谷区道玄坂1-2-3`）→ `東京都渋谷区****`
- **レイヤー B — 値パターンおよび再帰 JSON マスキング**（`SELECT 電話番号 AS col1` のような別名や `JSON`/`JSONB`/`TEXT` 内の値も検出）：
  - PEM 秘密鍵、JWT、クラウド/API キー（`sk-`、`AKIA...`、`ghp_...`、`AIza...`、`Bearer ...`）、DB 接続 URL、インライン `password=...`
  - メールアドレス、**Luhn + BIN 検証済み**決済カード（JCB、Visa、Mastercard、Amex、Discover、UnionPay、MIR）— 注文 ID や Snowflake ID の誤検知を防止
  - ネイティブ `JSON`/`JSONB` および `TEXT`/`VARCHAR` 内の JSON 文字列のキーと値を再帰的にマスク
- **モードとカスタマイズ**:
  - `standard` *(既定)*：上記の全ルールを有効化
  - `strict`：`username`/`nickname`/`ip` 列および値中の IPv4 アドレス（`192.168.10.20` → `192.168.*.*`）も追加マスク
  - `off`：結果マスキングを無効化
  - `DBEAVERMCP_MASKING_EXTRA_COLUMNS`・`DBEAVERMCP_MASKING_ALLOW_COLUMNS`・`DBEAVERMCP_MASKING_EXTRA_REGEX` で柔軟に調整可能。マスクが発生すると `"maskedValues": <件数>` が付与されます。

### 6. 本ツールの適用範囲外

アプリケーション層のガードは、データベース本体の権限管理を代替するものではありません：

- **書き込み権限を持つ DB ユーザー**: 最も確実な対策は、対象スキーマ／テーブルに対して **`SELECT` 権限のみを付与した専用アカウント**で接続することです。
- **副作用のあるユーザー定義関数 (UDF)**: 静的ブラックリストですべての独自 UDF を網羅することはできないため、読み取り専用アカウントには `EXECUTE` 権限を与えないでください。
- **業務固有の機密項目**: 独自の機密カラムや識別子がある場合は `DBEAVERMCP_MASKING_EXTRA_COLUMNS` / `DBEAVERMCP_MASKING_EXTRA_REGEX` を設定してください。
- **接続表示名**: DBeaver 上の接続名に実サーバーのホスト名が入っている場合は、`prod-db` のような安全な別名へ変更しておくことを推奨します。

---

## クイックスタート

### 方法 1: ビルド済みバイナリをダウンロード（推奨）

[Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases) からお使いの OS 向けアーカイブを取得してください：

- macOS Apple Silicon (ARM64): `dbeaver-mcp-rs-<version>-macos-arm64.tar.gz`
- macOS Intel (x64): `dbeaver-mcp-rs-<version>-macos-x64.tar.gz`
- Linux x64: `dbeaver-mcp-rs-<version>-linux-x64.tar.gz`
- Windows x64: `dbeaver-mcp-rs-<version>-windows-x64.zip`

各リリースには整合性検証用の `SHA256SUMS.txt` が同梱されています。展開後、AI ツールの設定で `dbeaver-mcp-rs`（macOS/Linux）または `dbeaver-mcp-rs.exe`（Windows）を指定してください。

### 方法 2: ソースからビルド

#### 前提条件
- Rust ツールチェーン（`edition = 2024`、Rust 1.93.0 で動作確認済み）
- 接続設定が保存されたローカル DBeaver

#### ビルドとテスト

```bash
# 全単体テストおよびプライバシー/SSH/エンジン E2E テストを実行（一時ワークスペースを使用、実際の DBeaverData には触れません）
cargo test

# 最適化済み単一リリースバイナリをビルド
cargo build --release
```

出力バイナリ：
- macOS / Linux: `target/release/dbeaver-mcp-rs`
- Windows: `target\release\dbeaver-mcp-rs.exe`

### 新リリースの公開 (GitHub Actions)

`v*` 形式のセマンティックバージョンタグをプッシュすると、Windows/Linux/macOS でのテスト、4 プラットフォーム向けパッケージ作成、`SHA256SUMS.txt` 生成、GitHub Release 公開が自動実行されます：

```bash
git tag -a v0.4.0 -m "Release v0.4.0"
git push origin v0.4.0
```

リポジトリの **Actions → Release → Run workflow** からの手動実行にも対応しています。

---

## AI ツールの設定

### Claude Code

```bash
# macOS / Linux
claude mcp add --scope user --transport stdio dbeaver-mcp -- /opt/dbeaver-mcp-rs/dbeaver-mcp-rs

# Windows (PowerShell)
claude mcp add --scope user --transport stdio dbeaver-mcp -- "C:\Tools\dbeaver-mcp-rs\dbeaver-mcp-rs.exe"
```

### Antigravity

`~/.gemini/config/mcp_config.json` を編集します：

```json
{
  "mcpServers": {
    "dbeaver-mcp": {
      "command": "/opt/dbeaver-mcp-rs/dbeaver-mcp-rs",
      "env": {
        "DBEAVERMCP_ALLOWED_CONNECTIONS": "billing-staging,analytics-ro",
        "DBEAVERMCP_QUERY_TIMEOUT_SECONDS": "15",
        "DBEAVERMCP_MASKING_MODE": "standard",
        "DBEAVERMCP_MASKING_EXTRA_COLUMNS": "salary,corporate_number"
      }
    }
  }
}
```

*(Windows では `"C:\\Tools\\dbeaver-mcp-rs\\dbeaver-mcp-rs.exe"` のようにバックスラッシュをエスケープしてください。)*

### Cursor

同じ `mcpServers` 設定を `~/.cursor/mcp.json` に追加します。

### Codex CLI

`~/.codex/config.toml` に追加します：

```toml
[mcp_servers.dbeaver-mcp]
command = "/opt/dbeaver-mcp-rs/dbeaver-mcp-rs"
```

---

## MCP ツール

### `list_available_connections`

引数なし。呼び出しのたびに DBeaver ワークスペースを動的に読み取るため、接続追加・変更時の再起動は不要です。安全なメタデータのみを返します：

| フィールド | 意味 |
|---|---|
| `connectionName` | `execute_read_only_query` に渡す一意な識別子 |
| `project` | DBeaver プロジェクト名 |
| `name` | DBeaver 上の接続表示名 |
| `dbType` | `postgresql`、`mysql`、`oracle`、`sqlserver`、`sqlite`、`jdbc`、または `unsupported` |
| `available` | クエリ実行が可能かどうか |
| `unavailableReason` | 利用不可時のみ出力：`CREDENTIALS_NOT_SAVED`、`UNSUPPORTED_DATABASE`、`DRIVER_NOT_FOUND`、`JAVA_NOT_FOUND`、`SSH_CREDENTIALS_NOT_SAVED`、`SSH_KEY_NOT_FOUND`、`SSH_AGENT_NOT_FOUND`、`INVALID_CONFIGURATION` |

### `execute_read_only_query`

| 引数 | 必須 | 既定値 | 意味 |
|---|---|---|---|
| `connectionName` | はい | — | `list_available_connections` が返した `connectionName` |
| `statements` | はい | — | SQL 文の配列（**1 要素につき 1 文**、順次実行、既定上限 50 件） |
| `timeoutInSeconds` | いいえ | `30` | 接続時間を含む呼び出し全体のタイムアウト秒数（`1..=設定上限`） |
| `maxRows` | いいえ | `200` | 1 文あたりの最大返却行数（`1..=5000`） |

文ごとの結果をコンパクトな JSON で返します（1 文が失敗しても後続の文は継続実行されます）。マスキングが適用された場合は `maskedValues` に件数が含まれます：

```json
{
  "results": [
    {
      "columns": ["id", "氏名", "電話番号", "メールアドレス", "マイナンバー", "status"],
      "rows": [
        [1, "山***", "090****5678", "t***@example.jp", "1234******9012", "ACTIVE"],
        [2, "佐***", "080****4321", "h***@example.jp", "9876******2109", "PENDING"]
      ],
      "truncated": true,
      "rowLimit": 2,
      "maskedValues": 8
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

## 設定オプション

すべての設定は環境変数または `--key=value` CLI フラグで指定できます（CLI フラグが優先されます）：

| 環境変数 | CLI フラグ | 既定値 | 説明 |
|---|---|---|---|
| `DBEAVERMCP_DBEAVER_WORKSPACE_DIR` | `--dbeavermcp.dbeaver.workspace-dir` / `--workspace-dir` | 標準の DBeaver `workspace6` | DBeaver ワークスペースパス |
| `DBEAVERMCP_ALLOWED_CONNECTIONS` | `--allowed-connections` | *(未指定 = すべて)* | カンマ区切りの許可接続リスト（`connectionName`、`name`、`project/name`） |
| `DBEAVERMCP_DENIED_CONNECTIONS` | `--denied-connections` | *(空)* | カンマ区切りの拒否接続リスト（許可リストより優先） |
| `DBEAVERMCP_QUERY_DEFAULT_MAX_ROWS` | `--dbeavermcp.query.default-max-rows` | `200` | `maxRows` 省略時の既定値 |
| `DBEAVERMCP_QUERY_MAX_ROWS_CEILING` | `--dbeavermcp.query.max-rows-ceiling` | `5000` | 指定可能な `maxRows` の最大値 |
| `DBEAVERMCP_QUERY_TIMEOUT_SECONDS` | `--dbeavermcp.query.timeout-seconds` | `30` | 既定および最大の呼び出しタイムアウト（秒） |
| `DBEAVERMCP_SSH_CONNECT_TIMEOUT_SECONDS` | `--dbeavermcp.ssh.connect-timeout-seconds` | `15` | SSH ホップごとの接続・認証タイムアウト（秒） |
| `DBEAVERMCP_MASKING_MODE` | `--dbeavermcp.masking.mode` / `--masking-mode` | `standard` | 機密データマスキングモード：`standard`、`strict`、`off` |
| `DBEAVERMCP_MASKING_EXTRA_COLUMNS` | `--dbeavermcp.masking.extra-columns` / `--masking-extra-columns` | *(空)* | `[REDACTED]` に置換する追加カラム名／部分文字列（カンマ区切り） |
| `DBEAVERMCP_MASKING_ALLOW_COLUMNS` | `--dbeavermcp.masking.allow-columns` / `--masking-allow-columns` | *(空)* | マスキングから除外するカラム名（カンマ区切り） |
| `DBEAVERMCP_MASKING_EXTRA_REGEX` | `--dbeavermcp.masking.extra-regex` / `--masking-extra-regex` | *(空)* | 文字列値マスク用のカスタム正規表現（`;;` 区切り） |
| `DBEAVERMCP_QUERY_MAX_STATEMENTS` | `--dbeavermcp.query.max-statements` | `50` | 1 回の呼び出しで実行できる最大 SQL 文数 |
| `DBEAVERMCP_QUERY_MAX_VALUE_LENGTH` | `--dbeavermcp.query.max-value-length` | `65536` | セルあたりの最大文字数（または Base64 前のバイト数） |
| `DBEAVERMCP_JDBC_BRIDGE_ENABLED` | `--dbeavermcp.jdbc.enabled` / `--jdbc-bridge-enabled` | `true` | 非ネイティブ DB 向け汎用 JDBC Bridge の有効化（`true` / `false`） |
| `DBEAVERMCP_DBEAVER_HOME` | `--dbeavermcp.dbeaver.home` / `--dbeaver-home` | *(自動検出)* | DBeaver インストール先の上書き（`${dbeaver_home}`・同梱 JRE 探索用） |
| `DBEAVERMCP_DBEAVER_DRIVERS_HOME` | `--dbeavermcp.dbeaver.drivers-home` / `--dbeaver-drivers-home` | 標準の DBeaver `drivers` フォルダ | ダウンロード済み JDBC JAR を格納する `${drivers_home}` の上書き |
| `DBEAVERMCP_DBEAVER_DRIVERS_FILE` | `--dbeavermcp.dbeaver.drivers-file` / `--dbeaver-drivers-file` | `<workspace>/.metadata/.config/drivers.xml` | DBeaver `drivers.xml` パスの上書き |
| `DBEAVERMCP_JAVA_PATH` | `--dbeavermcp.java.path` / `--java-path` | *(DBeaver JRE → `JAVA_HOME` → `PATH`)* | 汎用 JDBC Bridge が使用する Java 実行ファイルのパス |
| `DBEAVERMCP_DATABASES_DIR` | `--dbeavermcp.databases-dir` / `--databases-dir` | `<exe_dir>/databases` | `<provider>[/<driver>]/` JAR および `dialect.json` 用ドロップインフォルダ |

---

## プロジェクト構成

```text
dbeaver-mcp-rs/
├── .github/workflows/
│   ├── ci.yml                # クロスプラットフォーム CI (Windows / Linux / macOS)
│   └── release.yml           # 4 プラットフォーム向け自動 GitHub Release + SHA256SUMS.txt
├── Cargo.toml
├── README.md                 # 英語ドキュメント
├── README.es.md              # スペイン語ドキュメント
├── README.ja.md              # 日本語ドキュメント
├── README.ko.md              # 韓国語ドキュメント
├── README.ru.md              # ロシア語ドキュメント
├── README.zh-CN.md           # 簡体字中国語ドキュメント
├── jdbc-bridge/
│   ├── JdbcBridge.java       # 依存関係ゼロの Java 17+ JDBC マイクロワーカーソース
│   └── jdbc-bridge.jar       # Rust バイナリに内蔵される 15 KB コンパイル済みワーカー
├── src/
│   ├── main.rs               # エントリーポイント：設定読み込みと MCP stdio サーバー起動
│   ├── config.rs             # 環境変数・CLI フラグ・許可/拒否リスト・マスキング・JDBC 設定
│   ├── masking.rs            # クエリ結果の機密データマスキングエンジン（列＋値＋再帰 JSON）
│   ├── redact.rs             # エラー機密情報除去（URL・パスワード・ホスト・IP・ローカルパス）
│   ├── dbeaver/
│   │   ├── crypto.rs         # DBeaver credentials-config.json の AES-128-CBC 復号
│   │   ├── drivers.rs        # drivers.xml パーサー・JRE 自動検出・dialect.json ローダー
│   │   ├── url.rs            # PostgreSQL / MySQL / Oracle / SQL Server / SQLite URL パーサー
│   │   └── workspace.rs      # マルチプロジェクト走査・名前衝突解消・安全な一覧生成
│   ├── guard/
│   │   ├── lexical.rs        # 第 1 層：字句解析スキャナ（単文・コメント・q 引用・[識別子]）
│   │   ├── syntax.rs         # 第 2 層：sqlparser AST ビジター（テーブル値関数・ロックヒント対応）
│   │   └── dialects.rs       # データベース方言別の禁止関数レジストリ
│   ├── db/
│   │   ├── postgres.rs       # 純 Rust PostgreSQL 読み取り専用エグゼキュータ
│   │   ├── mysql.rs          # 純 Rust MySQL 読み取り専用エグゼキュータ（テキストプロトコル対応）
│   │   ├── oracle.rs         # 純 Rust Oracle 読み取り専用エグゼキュータ（Service Name / SID / TNS）
│   │   ├── sqlserver.rs      # 純 Rust SQL Server 読み取り専用エグゼキュータ（TDS 7.4/8.0）
│   │   ├── sqlite.rs         # ネイティブ SQLite 読み取り専用エグゼキュータ（SQLITE_OPEN_READONLY）
│   │   ├── jdbc.rs           # 汎用 JDBC Bridge ランナー（stdin JSON パイプ＋タイムアウト）
│   │   └── value.rs          # 文字列／バイト切り詰めと高精度 Decimal JSON 変換
│   ├── ssh/
│   │   └── mod.rs            # 純 Rust 単段・多段 SSH トンネル（`127.0.0.1:0` フォワーダ）
│   └── mcp/
│       └── mod.rs            # MCP JSON-RPC 2.0 stdio トランスポートおよびツールハンドラ
└── tests/
    ├── engines_e2e.rs        # ネイティブ SQLite・SQL Server および実 JVM JDBC Bridge E2E テスト
    ├── mcp_privacy_e2e.rs    # プライバシーゼロリークおよび実バイナリ stdio E2E テスト
    └── ssh_tunnel_e2e.rs     # インプロセス 1 段・2 段 SSH 転送 E2E テスト
```

---

## クレジットとライセンス

- [FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp)、[dbeaver-config](https://github.com/FelipeFlohr/dbeaver-config)、[dbpeek](https://github.com/FelipeFlohr/dbpeek) に着想を得ています。
- [MIT ライセンス](LICENSE)の下で公開されています。
