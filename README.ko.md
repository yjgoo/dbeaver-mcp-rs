# dbeaver-mcp-rs

[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.yjgoo%2Fdbeaver--mcp--rs-2563EB?logo=modelcontextprotocol&logoColor=white)](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.yjgoo%2Fdbeaver-mcp-rs/versions/latest)
[![Release](https://img.shields.io/github/v/release/yjgoo/dbeaver-mcp-rs?logo=github)](https://github.com/yjgoo/dbeaver-mcp-rs/releases)
[![CI](https://github.com/yjgoo/dbeaver-mcp-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/yjgoo/dbeaver-mcp-rs/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2024-DEA584?logo=rust&logoColor=black)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-555555)](https://github.com/yjgoo/dbeaver-mcp-rs/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E)](LICENSE)

[English](README.md) | [Español](README.es.md) | [日本語](README.ja.md) | **한국어** | [Русский](README.ru.md) | [简体中文](README.zh-CN.md)

> **`rs` = Rust & Security** — 프라이버시와 보안을 최우선으로 설계된 Rust 기반 [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) 서버입니다. 로컬 [DBeaver](https://dbeaver.io/)에 저장된 데이터베이스 연결(PostgreSQL, MySQL/MariaDB, Oracle, SQL Server, SQLite **네이티브 지원** + Tibero, CUBRID, ClickHouse, Snowflake, IBM DB2, DuckDB 등 기타 DBeaver JDBC 데이터베이스용 **범용 JDBC Bridge** 및 멀티홉 SSH 터널 포함)을 통해 AI 도구가 **엄격한 읽기 전용 SQL**만 실행하도록 하며, **접속 URL, 비밀번호 및 조회 결과의 민감한 개인정보/시크릿을 LLM에 절대 노출하지 않습니다**.

[FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp)에서 영감을 받아 Rust 하이브리드 아키텍처로 처음부터 재작성했습니다. 상위 5대 데이터베이스는 JVM이나 Oracle Instant Client 없이 즉시 실행되는 순수 Rust 네이티브 드라이버로 처리하고, 그 외 데이터베이스는 DBeaver에 내장된 JRE와 `drivers.xml` JAR를 필요할 때만 재사용하는 15 KB 초경량 JDBC 워커로 연결하되 Rust가 유일한 보안·프라이버시 게이트웨이 역할을 수행합니다.

---

## AI 에이전트로 원클릭 설치

**Claude Code**, **Codex**, **Antigravity**, **Cursor** 등을 사용 중이라면 에이전트에 다음 한 줄만 입력하세요:

```text
https://github.com/yjgoo/dbeaver-mcp-rs 설치해 줘
```

에이전트가 [Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases)에서 운영체제에 맞는 바이너리를 내려받고 `SHA256SUMS.txt`를 검증한 뒤 MCP 설정에 `dbeaver-mcp`를 자동으로 등록합니다. 직접 설치하려면 [빠른 시작](#빠른-시작) 또는 [AI 도구 연동 설정](#ai-도구-연동-설정)을 참고하세요.

---

## 왜 `Rust & Security`인가요?

| 항목 | 기존 방식 / 원본 도구 | `dbeaver-mcp-rs` (**Rust & Security**) |
|---|---|---|
| **연결 목록 노출 범위** | 전체 JDBC `url`을 그대로 반환 (URL에 비밀번호나 사내 호스트/IP가 포함되면 LLM 컨텍스트에 즉시 노출) | **구조적 제로 리크 (Privacy by Construction)**: `ConnectionListing`에는 `connectionName`, `project`, `name`, `dbType`, `available`, 고정 열거형 `unavailableReason`만 존재하며 `url`, `host`, `port`, `password` 필드 자체가 없습니다 |
| **오류 메시지 보안** | 드라이버 오류에 `user@ip`, JDBC URL, 로컬 경로가 자주 노출됨 | **전구간 마스킹 (`Redactor`)**: 오류가 응답으로 나가기 전에 원본 URL, 평문/인코딩 비밀번호, 호스트명, `IP:port`, 사용자명, 로컬 `DBeaverData` 및 SSH 키 경로를 모두 제거합니다 |
| **조회 결과 데이터 보안** | DB 행의 개인정보, 토큰, 시크릿을 원문 그대로 LLM에 전송 | **자동 민감정보 마스킹 (`DataMasker`)**: 기본 활성화(`standard` 모드)되어 비밀번호/시크릿 컬럼, 주민등록번호, Luhn+BIN 검증 카드번호, 계좌번호, 휴대폰, 이메일, API 키, JWT, 개인키, 중첩 JSON 필드를 자동 마스킹합니다 |
| **자격 증명 처리** | 저장된 비밀번호 파일 복호화 | `credentials-config.json`(AES-128-CBC)을 메모리 내에서만 복호화하고 URL 내장 자격 증명도 자동 추출하며, 커스텀 `Debug` 구현으로 모든 민감 필드를 `[REDACTED]` 처리합니다 |
| **읽기 전용 보호** | 4단계 읽기 전용 가드 | **4단계 읽기 전용 보호** + MySQL `/*!...*/` 실행 주석, `INTO OUTFILE/DUMPFILE`, `:=` 변수 대입, `SHOW VARIABLES`, SQL Server `WITH (UPDLOCK)` 힌트 및 100개 이상의 위험 함수 차단 |
| **접근 범위 제어** | 워크스페이스의 모든 연결 노출 | `DBEAVERMCP_ALLOWED_CONNECTIONS` / `DBEAVERMCP_DENIED_CONNECTIONS`로 화이트리스트·블랙리스트 제어 |
| **바이너리 크기 및 실행** | ~90 MB 번들 (JRE 포함), 기본 256 MB 힙 | **단일 네이티브 바이너리 (~20 MB)** — PostgreSQL/MySQL/Oracle/SQL Server/SQLite는 JVM 불필요, 기타 JDBC DB만 DBeaver 내장 JRE 재사용 |

---

## 지원 데이터베이스

| 데이터베이스 | 실행 엔진 | TLS | 비고 |
|---|---|---|---|
| **PostgreSQL** | **네이티브 Rust** (`sqlx`) | `rustls` (`sslmode=disable/allow/prefer/require/verify-ca/verify-full`) | `default_transaction_read_only=on`, `BEGIN TRANSACTION READ ONLY`, `SET LOCAL statement_timeout` 강제 적용 |
| **MySQL / MariaDB** | **네이티브 Rust** (`sqlx`) | `rustls` (`sslMode`, `useSSL`) | `SET SESSION TRANSACTION READ ONLY`, `START TRANSACTION READ ONLY` 강제 적용; `SHOW`/`DESCRIBE`/`EXPLAIN`은 텍스트 프로토콜 자동 전환 (`ER_UNSUPPORTED_PS 1295` 방지) |
| **Oracle** | **네이티브 Rust** (`oracle-rs`) | `rustls` (`TCPS` / `ssl=true`) | 순수 Rust TNS/TTC 씬 드라이버(**Oracle Instant Client / OCI 불필요**); Service Name, SID, TNS 디스크립터 지원; `SET TRANSACTION READ ONLY`, 제한적 LOB 읽기 및 `ROLLBACK` 강제 |
| **SQL Server** | **네이티브 Rust** (`tiberius`) | `rustls` (TDS 7.4 / TDS 8.0 `encrypt=strict`, `trustServerCertificate`) | 순수 Rust TDS 드라이버; `ApplicationIntent=ReadOnly`, `SET ROWCOUNT`, `BEGIN TRANSACTION` + `ROLLBACK` 강제; 명명된 인스턴스(`host\SQLEXPRESS`) 및 `jtds` URL 지원 |
| **SQLite** | **네이티브 Rust** (`sqlx`) | 로컬 파일 | OS/라이브러리 수준 `SQLITE_OPEN_READONLY` + `PRAGMA query_only = ON` + `BEGIN`/`ROLLBACK`; 비밀번호 저장 불필요, 로컬 파일 경로 비노출 |
| **기타 DBeaver JDBC 데이터베이스** *(Tibero, CUBRID, ClickHouse, Snowflake, IBM DB2, DuckDB, Firebird, Trino 등)* | **범용 JDBC Bridge** *(하이브리드)* | JDBC 드라이버 처리 | DBeaver 내장 JRE + `drivers.xml` JAR 재사용(또는 `databases/<provider>/` JAR + 선언형 `dialect.json`); 모든 SQL 가드, SSH 터널, 오류·PII 마스킹은 Rust가 직접 제어 |
| **SSH 터널 연결** | **네이티브 Rust** (`russh`) | 순수 Rust `russh` (`ring`) | 네이티브 및 JDBC 연결 모두 지원: 비밀번호, `keyboard-interactive`, 개인키(OpenSSH/PEM/PKCS#8/PuTTY `.ppk`), SSH 에이전트(`SSH_AUTH_SOCK`, Windows OpenSSH Agent, Pageant), 멀티홉 점프 서버 |

---

## 보안 아키텍처

### 1. 구조적 제로 리크 (Privacy by Construction)

- **최소 스키마 목록**: `list_available_connections`는 연결 식별자와 사용 가능 여부만 반환합니다:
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
- **멀티 프로젝트 이름 충돌 해소**: DBeaver 워크스페이스 규칙과 동일합니다:
  - 전체에서 고유한 이름 → `<name>`
  - 프로젝트 간 중복 → `<project>/<name>`
  - 같은 프로젝트 내 중복 → `<project>/<name> [<id>]`
- **자동 오류 스크러빙**: 모든 접속·인증·쿼리 오류는 `Redactor::scrub`를 거쳐 URL, 비밀번호, 호스트, 사용자명, `IP:port`, 로컬 `DBeaverData` 및 SSH 키 경로를 제거한 뒤 전달됩니다.

### 2. 4단계 읽기 전용 SQL 보호

모든 SQL 문장은 행을 반환하기 전에 4개의 독립된 보안 계층을 통과해야 합니다:

1. **어휘 가드 (Lexical Guard)**:
   - 항목당 단일 문장만 허용합니다(끝의 `;` 하나만 허용, 다중 문장 주입 차단).
   - 닫히지 않은 문자열/식별자/주석, 중첩 블록 주석(`/* /* ... */ */`), `//` 모호성, MySQL 실행 조건 주석(`/*!50000 ... */`)을 차단합니다.
   - 첫 키워드는 `SELECT`, `WITH`, `EXPLAIN`, `SHOW`, `VALUES`, `DESCRIBE`, `DESC`만 허용됩니다.
2. **AST 구문 가드 (`sqlparser`)**:
   - 엔진별 방언(`PostgreSqlDialect`, `MySqlDialect`, `MsSqlDialect`, `SQLiteDialect`, `GenericDialect`)으로 파싱하고 문장·표현식·테이블 반환 함수를 재귀 검사합니다.
   - 모든 DML/DDL/트랜잭션/권한/세션 변경 문장 및 데이터 수정 CTE(`WITH d AS (DELETE ... RETURNING *) SELECT * FROM d`)를 차단합니다.
   - 잠금 절(`FOR UPDATE`, `FOR SHARE`, `LOCK IN SHARE MODE`), T-SQL 테이블 잠금 힌트(`WITH (UPDLOCK / XLOCK / HOLDLOCK / TABLOCKX / SERIALIZABLE)`), `SELECT ... INTO` / `INTO OUTFILE` / `INTO DUMPFILE`, MySQL `:=` 변수 대입, `NEXTVAL`, `SHOW VARIABLES`를 차단합니다.
   - 방언별 위험 스칼라·테이블 함수를 차단합니다(스키마 한정 호출 `pg_catalog.pg_read_file` 포함):
     - **PostgreSQL**: `pg_read_file`, `pg_terminate_backend`, `dblink*`, `lo_*`, `set_config`, `current_setting`, `pg_advisory_lock*`, `query_to_xml*`, `pg_sleep*`, `nextval`, `setval` 등 100+ 함수.
     - **MySQL**: `load_file`, `get_lock`, `release_lock`, `release_all_locks`, `is_free_lock`, `is_used_lock`, `sleep`, `benchmark`, `sys_exec`, `sys_eval` 및 복제/GTID 대기 함수.
     - **Oracle**: `utl_http.*`, `utl_tcp.*`, `utl_smtp.*`, `utl_file.*`, `dbms_sql.*`, `dbms_xmlgen.*`, `dbms_lock.*`, `dbms_pipe.*`, `dbms_aq.*`, `dbms_java.*`, `bfilename`, `httpuritype` 등 60+ 패키지·함수.
     - **SQL Server**: `OPENROWSET`, `OPENDATASOURCE`, `OPENQUERY`, `xp_*`, `sp_oa*`, `sp_configure`, `sp_executesql`, `fn_dblog`, `fn_get_audit_file`, `WAITFOR`.
     - **SQLite**: `load_extension`, `fts3_tokenizer`, `readfile`, `writefile`, `edit`, `sqlar_*` (`PRAGMA` / `ATTACH` / `VACUUM`은 1단계에서 차단).
     - **범용 JDBC**: 공통 위험 함수 목록 + ClickHouse(`url`/`s3`/`remote`/`file`/`executable`)·DuckDB(`read_csv`/`read_parquet`/`glob`/`http_get`) 기본 규칙 + `dialect.json`의 `forbiddenFunctions`.
3. **데이터베이스 계층 읽기 전용 강제**:
   - **PostgreSQL**: `default_transaction_read_only=on`, 문장별 `BEGIN TRANSACTION READ ONLY` 및 `SET LOCAL statement_timeout`.
   - **MySQL**: `SET SESSION TRANSACTION READ ONLY`, 문장별 `START TRANSACTION READ ONLY` 및 `SET SESSION max_execution_time`.
   - **Oracle**: 문장별 `SET TRANSACTION READ ONLY` (`q'[...]'` 대체 인용 및 제한적 LOB 읽기 포함).
   - **SQL Server**: `ApplicationIntent=ReadOnly`, 명시적 `BEGIN TRANSACTION` 및 서버 측 `SET ROWCOUNT <maxRows+1>`.
   - **SQLite**: `SQLITE_OPEN_READONLY`(`read_only(true)`, `create_if_missing(false)`) + `PRAGMA query_only = ON`.
   - **범용 JDBC Bridge**: `conn.setReadOnly(true)`, `conn.setAutoCommit(false)`, 선택적 `readOnlyTransactionSql`, `stmt.setMaxRows`, `stmt.setQueryTimeout` 및 제한적 `Blob`/`Clob` 스트리밍.
4. **무조건 롤백 및 리소스 제한**:
   - 매 호출마다 새 연결을 열고, 각 문장 종료 후 무조건 `ROLLBACK`한 뒤 연결을 닫습니다.
   - 전체 호출 타임아웃(기본 30초), 행 수 상한(기본 200, 최대 5000), 셀당 최대 길이(기본 65,536자 또는 Base64 인코딩 전 바이트)를 강제합니다.

### 3. 범용 JDBC Bridge 및 선언형 `databases/` 확장

5대 네이티브 Rust 엔진 외의 데이터베이스(Tibero, CUBRID, ClickHouse, Snowflake, IBM DB2, DuckDB 등)에는 바이너리에 내장된 15 KB 초경량 Java 17+ 워커(`jdbc-bridge.jar`)가 온디맨드로 실행됩니다:

- **추가 설치 불필요**: DBeaver에 포함된 JRE를 자동으로 찾아 실행하며(`JAVA_HOME` / `PATH` 폴백), DBeaver의 `drivers.xml`에서 다운로드된 JDBC JAR 경로(`${drivers_home}` / `${dbeaver_home}`)를 자동 로드합니다.
- **철저한 자격 증명 격리**: JDBC URL과 계정 정보는 CLI 인자나 환경 변수가 아닌 **stdin JSON 파이프**로만 전달됩니다. 모든 오류는 Rust `Redactor`가 정화하고, 모든 결과 행은 Rust `DataMasker`가 마스킹합니다.
- **선택적 드롭인 확장 (`databases/`)**: `<실행파일 디렉터리>/databases/<provider>/` 또는 `<provider>/<driver>/` (또는 `DBEAVERMCP_DATABASES_DIR`)에 JDBC JAR와 **순수 선언형 `dialect.json`**(Groovy 등 임의 코드 실행 없음)을 배치할 수 있습니다:
  ```json
  {
    "driverClass": "com.tmax.tibero.jdbc.TbDriver",
    "forbiddenFunctions": ["custom_internal_proc"],
    "readOnlyTransactionSql": "SET TRANSACTION READ ONLY",
    "connectionProperties": { "loginTimeout": "10" }
  }
  ```

### 4. 프라이버시 안전 SSH 터널

DBeaver 연결의 **SSH** 탭 설정을 그대로 지원합니다:

- **인증 방식**: 비밀번호(`keyboard-interactive` 폴백), 개인키 파일 또는 인라인 키(OpenSSH Ed25519/RSA/ECDSA, PEM, PKCS#8, PuTTY `.ppk`, 암호 구문 지원), SSH 에이전트(`SSH_AUTH_SOCK`, Windows OpenSSH Agent `\\.\pipe\openssh-ssh-agent`, Pageant).
- **멀티홉 점프 서버**: DBeaver에 설정된 순서대로 체인 포워딩(`jumpServer0` → `jumpServer1` → ... → 최종 배스천 → DB).
- **루프백 격리 및 직접 연결 금지**: 매 호출마다 `127.0.0.1` 임시 포트에만 바인딩하고 종료 시 즉시 해제합니다. SSH 터널이 실패해도 **절대 직접 연결로 폴백하지 않습니다**.
- **제로 리크 SSH 오류**: 오류에는 홉 번호(`SSH hop 1: authentication failed`)만 표시하며 배스천 호스트, 사용자명, 비밀번호, 키 경로는 노출하지 않습니다.

### 5. 조회 결과 자동 민감정보 마스킹

기본 활성화(`DBEAVERMCP_MASKING_MODE=standard`)되어 `execute_read_only_query`의 모든 셀이 2단계 마스킹 엔진을 거칩니다:

- **1단계 — 컬럼명 기반 마스킹** (`snake_case`, `camelCase`, 테이블 접두사 및 한국어·영어 컬럼명 지원; `_at`, `_count`, `_verified`, `is_*` 등 메타데이터 컬럼 자동 제외):
  - **시크릿/자격 증명** (`비밀번호`, `암호`, `비밀키`, `토큰`, `password`, `secret`, `api_key`, `access_token`, `private_key`, `cvv` 등) → `[REDACTED]`
  - **휴대폰 / 전화번호** (`휴대폰`, `전화번호`, `연락처` — 예: `010-1234-5678`) → `010****5678`
  - **이메일** (`이메일`, `메일`, `email` — 예: `minsu.kim@example.kr`) → `m***@example.kr`
  - **주민등록번호 / 여권** (`주민등록번호`, `주민번호`, `rrn`, `여권` — 예: `900101-1234567`) → `9001******4567`
  - **계좌번호 / 카드번호** (`계좌번호`, `카드번호` — 예: `110-123-456789`) → `1101****6789`
  - **실명 / 성명** (`성명`, `실명`, `이름`, `수령인`, `예금주` — 예: `김민수`) → `김**`
  - **주소 / 배송지** (`주소`, `배송지` — 예: `서울특별시 강남구 테헤란로 123`) → `서울특별시 ****`
- **2단계 — 값 패턴 및 재귀 JSON 마스킹** (`SELECT 휴대폰 AS col1` 같은 별칭이나 `JSON`/`JSONB`/`TEXT` 내부의 민감값도 탐지):
  - PEM 개인키, JWT, 클라우드/API 키(`sk-`, `AKIA...`, `ghp_...`, `AIza...`, `Bearer ...`), DB URL, 인라인 `password=...`
  - 이메일 주소, **Luhn + BIN 검증** 결제 카드(Visa, Mastercard, Amex, Discover, JCB, UnionPay, MIR) — 주문번호나 Snowflake ID 오탐 방지
  - 네이티브 `JSON`/`JSONB` 및 `TEXT` 문자열 속 JSON의 키와 값을 재귀 마스킹
- **모드 및 커스터마이징**:
  - `standard` *(기본값)*: 위 규칙 전체 적용
  - `strict`: `username`/`nickname`/`ip` 컬럼 및 텍스트 내 IPv4 주소(`192.168.10.20` → `192.168.*.*`) 추가 마스킹
  - `off`: 결과 마스킹 비활성화
  - `DBEAVERMCP_MASKING_EXTRA_COLUMNS`, `DBEAVERMCP_MASKING_ALLOW_COLUMNS`, `DBEAVERMCP_MASKING_EXTRA_REGEX`로 세밀하게 조정할 수 있으며, 마스킹된 셀이 있으면 응답에 `"maskedValues": <개수>`가 포함됩니다.

### 6. 보안 범위 안내

애플리케이션 가드는 DB 권한 통제를 완전히 대체할 수 없습니다:

- **DB 읽기 전용 계정**: 가장 강력한 보호는 허용된 스키마/테이블에 **`SELECT` 권한만 부여된 DB 계정**을 사용하는 것입니다.
- **부작용이 있는 사용자 정의 함수(UDF)**: 정적 차단 목록으로 모든 사내 UDF를 식별할 수 없으므로 읽기 전용 계정에 `EXECUTE` 권한을 주지 마세요.
- **도메인 특화 민감 컬럼**: 사내 고유 민감 필드는 `DBEAVERMCP_MASKING_EXTRA_COLUMNS` / `DBEAVERMCP_MASKING_EXTRA_REGEX`에 추가하세요.
- **연결 표시 이름**: DBeaver 연결 이름에 실제 서버 도메인이 들어 있다면 `prod-db` 같은 친숙한 별칭으로 변경하는 것을 권장합니다.

---

## 빠른 시작

### 방법 1: 사전 빌드 바이너리 다운로드 (권장)

[Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases) 페이지에서 플랫폼에 맞는 압축 파일을 내려받으세요:

- macOS Apple Silicon (ARM64): `dbeaver-mcp-rs-<version>-macos-arm64.tar.gz`
- macOS Intel (x64): `dbeaver-mcp-rs-<version>-macos-x64.tar.gz`
- Linux x64: `dbeaver-mcp-rs-<version>-linux-x64.tar.gz`
- Windows x64: `dbeaver-mcp-rs-<version>-windows-x64.zip`

모든 릴리스에는 무결성 검증용 `SHA256SUMS.txt`가 포함됩니다. 압축 해제 후 AI 도구 설정에서 `dbeaver-mcp-rs` (macOS/Linux) 또는 `dbeaver-mcp-rs.exe` (Windows)를 지정하세요.

### 방법 2: 소스에서 직접 빌드

#### 사전 요구 사항
- Rust 툴체인 (`edition = 2024`, Rust 1.93.0 검증 완료)
- 연결이 저장된 로컬 DBeaver

#### 빌드 및 테스트

```bash
# 모든 단위 테스트 및 프라이버시/SSH/엔진 E2E 테스트 실행 (임시 가상 워크스페이스 사용, 실제 DBeaverData 미접근)
cargo test

# 최적화된 단일 릴리스 실행 파일 빌드
cargo build --release
```

빌드 결과물:
- macOS / Linux: `target/release/dbeaver-mcp-rs`
- Windows: `target\release\dbeaver-mcp-rs.exe`

### 새 릴리스 배포 (GitHub Actions)

`v*` 형식의 시맨틱 버전 태그를 푸시하면 Windows/Linux/macOS 테스트, 4개 플랫폼 패키징, `SHA256SUMS.txt` 생성 및 GitHub Release 게시가 자동으로 수행됩니다:

```bash
git tag -a v0.4.0 -m "Release v0.4.0"
git push origin v0.4.0
```

저장소의 **Actions → Release → Run workflow**에서 수동 실행도 가능합니다.

---

## AI 도구 연동 설정

### Claude Code

```bash
# macOS / Linux
claude mcp add --scope user --transport stdio dbeaver-mcp -- /opt/dbeaver-mcp-rs/dbeaver-mcp-rs

# Windows (PowerShell)
claude mcp add --scope user --transport stdio dbeaver-mcp -- "C:\Tools\dbeaver-mcp-rs\dbeaver-mcp-rs.exe"
```

### Antigravity

`~/.gemini/config/mcp_config.json` 파일을 편집합니다:

```json
{
  "mcpServers": {
    "dbeaver-mcp": {
      "command": "/opt/dbeaver-mcp-rs/dbeaver-mcp-rs",
      "env": {
        "DBEAVERMCP_ALLOWED_CONNECTIONS": "billing-staging,analytics-ro",
        "DBEAVERMCP_QUERY_TIMEOUT_SECONDS": "15",
        "DBEAVERMCP_MASKING_MODE": "standard",
        "DBEAVERMCP_MASKING_EXTRA_COLUMNS": "salary,biz_reg_no"
      }
    }
  }
}
```

*(Windows에서는 `"C:\\Tools\\dbeaver-mcp-rs\\dbeaver-mcp-rs.exe"`처럼 백슬래시를 이스케이프하여 작성하세요.)*

### Cursor

`~/.cursor/mcp.json`에 동일한 `mcpServers` 항목을 추가합니다.

### Codex CLI

`~/.codex/config.toml`에 추가합니다:

```toml
[mcp_servers.dbeaver-mcp]
command = "/opt/dbeaver-mcp-rs/dbeaver-mcp-rs"
```

---

## MCP 도구

### `list_available_connections`

인자 없음. 매 호출마다 DBeaver 워크스페이스를 실시간으로 읽어(연결 변경 시 재시작 불필요) 안전한 메타데이터만 반환합니다:

| 필드 | 설명 |
|---|---|
| `connectionName` | `execute_read_only_query`에 전달할 고유 식별자 |
| `project` | DBeaver 프로젝트 이름 |
| `name` | DBeaver 내 연결 표시 이름 |
| `dbType` | `postgresql`, `mysql`, `oracle`, `sqlserver`, `sqlite`, `jdbc` 또는 `unsupported` |
| `available` | 조회 가능 여부 |
| `unavailableReason` | 사용 불가 시에만 포함: `CREDENTIALS_NOT_SAVED`, `UNSUPPORTED_DATABASE`, `DRIVER_NOT_FOUND`, `JAVA_NOT_FOUND`, `SSH_CREDENTIALS_NOT_SAVED`, `SSH_KEY_NOT_FOUND`, `SSH_AGENT_NOT_FOUND`, `INVALID_CONFIGURATION` |

### `execute_read_only_query`

| 인자 | 필수 | 기본값 | 설명 |
|---|---|---|---|
| `connectionName` | 예 | — | `list_available_connections`에서 반환된 `connectionName` |
| `statements` | 예 | — | 실행할 SQL 문장 배열 (**항목당 1문장**, 순차 실행, 기본 최대 50개) |
| `timeoutInSeconds` | 아니오 | `30` | 연결 시간 포함 전체 호출 제한 시간(초) (`1..=설정 상한`) |
| `maxRows` | 아니오 | `200` | 문장당 최대 반환 행 수 (`1..=5000`) |

문장별 결과를 컴팩트 JSON으로 반환하며(한 문장이 실패해도 후속 문장은 계속 실행), 마스킹이 적용되면 `maskedValues`에 개수가 기록됩니다:

```json
{
  "results": [
    {
      "columns": ["id", "성명", "휴대폰", "이메일", "주민등록번호", "status"],
      "rows": [
        [1, "김**", "010****5678", "m***@example.kr", "9001******4567", "ACTIVE"],
        [2, "박**", "010****4321", "j***@example.kr", "9205******8901", "PENDING"]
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

## 환경 설정

모든 옵션은 환경 변수 또는 `--key=value` CLI 플래그로 설정할 수 있습니다(CLI 플래그가 우선합니다):

| 환경 변수 | CLI 플래그 | 기본값 | 설명 |
|---|---|---|---|
| `DBEAVERMCP_DBEAVER_WORKSPACE_DIR` | `--dbeavermcp.dbeaver.workspace-dir` / `--workspace-dir` | 표준 DBeaver `workspace6` | DBeaver 워크스페이스 경로 |
| `DBEAVERMCP_ALLOWED_CONNECTIONS` | `--allowed-connections` | *(미설정 = 전체)* | 쉼표 구분 허용 연결 목록 (`connectionName`, `name`, `project/name`) |
| `DBEAVERMCP_DENIED_CONNECTIONS` | `--denied-connections` | *(비어 있음)* | 쉼표 구분 차단 연결 목록 (허용 목록보다 우선) |
| `DBEAVERMCP_QUERY_DEFAULT_MAX_ROWS` | `--dbeavermcp.query.default-max-rows` | `200` | `maxRows` 생략 시 기본값 |
| `DBEAVERMCP_QUERY_MAX_ROWS_CEILING` | `--dbeavermcp.query.max-rows-ceiling` | `5000` | 허용 가능한 최대 `maxRows` |
| `DBEAVERMCP_QUERY_TIMEOUT_SECONDS` | `--dbeavermcp.query.timeout-seconds` | `30` | 기본 및 최대 호출 타임아웃(초) |
| `DBEAVERMCP_SSH_CONNECT_TIMEOUT_SECONDS` | `--dbeavermcp.ssh.connect-timeout-seconds` | `15` | SSH 홉당 접속/인증 타임아웃(초) |
| `DBEAVERMCP_MASKING_MODE` | `--dbeavermcp.masking.mode` / `--masking-mode` | `standard` | 민감정보 마스킹 모드: `standard`, `strict`, `off` |
| `DBEAVERMCP_MASKING_EXTRA_COLUMNS` | `--dbeavermcp.masking.extra-columns` / `--masking-extra-columns` | *(비어 있음)* | `[REDACTED]`로 완전 마스킹할 추가 컬럼명/부분 문자열(쉼표 구분) |
| `DBEAVERMCP_MASKING_ALLOW_COLUMNS` | `--dbeavermcp.masking.allow-columns` / `--masking-allow-columns` | *(비어 있음)* | 마스킹에서 제외할 컬럼명(쉼표 구분) |
| `DBEAVERMCP_MASKING_EXTRA_REGEX` | `--dbeavermcp.masking.extra-regex` / `--masking-extra-regex` | *(비어 있음)* | 문자열 값 마스킹용 커스텀 정규식 (`;;` 구분) |
| `DBEAVERMCP_QUERY_MAX_STATEMENTS` | `--dbeavermcp.query.max-statements` | `50` | 호출당 최대 문장 수 |
| `DBEAVERMCP_QUERY_MAX_VALUE_LENGTH` | `--dbeavermcp.query.max-value-length` | `65536` | 셀당 최대 문자 수(또는 Base64 인코딩 전 바이트) |
| `DBEAVERMCP_JDBC_BRIDGE_ENABLED` | `--dbeavermcp.jdbc.enabled` / `--jdbc-bridge-enabled` | `true` | 비네이티브 DB용 범용 JDBC Bridge 활성화 여부 |
| `DBEAVERMCP_DBEAVER_HOME` | `--dbeavermcp.dbeaver.home` / `--dbeaver-home` | *(자동 감지)* | DBeaver 설치 경로 재정의 (`${dbeaver_home}` 및 내장 JRE 탐색용) |
| `DBEAVERMCP_DBEAVER_DRIVERS_HOME` | `--dbeavermcp.dbeaver.drivers-home` / `--dbeaver-drivers-home` | 표준 DBeaver `drivers` 경로 | JDBC JAR가 저장된 `${drivers_home}` 경로 재정의 |
| `DBEAVERMCP_DBEAVER_DRIVERS_FILE` | `--dbeavermcp.dbeaver.drivers-file` / `--dbeaver-drivers-file` | `<workspace>/.metadata/.config/drivers.xml` | DBeaver `drivers.xml` 경로 재정의 |
| `DBEAVERMCP_JAVA_PATH` | `--dbeavermcp.java.path` / `--java-path` | *(DBeaver JRE → `JAVA_HOME` → `PATH`)* | 범용 JDBC Bridge가 사용할 Java 실행 파일 경로 |
| `DBEAVERMCP_DATABASES_DIR` | `--dbeavermcp.databases-dir` / `--databases-dir` | `<exe_dir>/databases` | `<provider>[/<driver>]/` JAR 및 `dialect.json` 드롭인 디렉터리 |

---

## 프로젝트 구조

```text
dbeaver-mcp-rs/
├── .github/workflows/
│   ├── ci.yml                # 크로스 플랫폼 CI (Windows / Linux / macOS)
│   └── release.yml           # 4개 플랫폼 GitHub Release 자동 빌드 + SHA256SUMS.txt
├── Cargo.toml
├── README.md                 # 영어 문서
├── README.es.md              # 스페인어 문서
├── README.ja.md              # 일본어 문서
├── README.ko.md              # 한국어 문서
├── README.ru.md              # 러시아어 문서
├── README.zh-CN.md           # 중국어(간체) 문서
├── jdbc-bridge/
│   ├── JdbcBridge.java       # 무의존성 Java 17+ 초경량 JDBC 워커 소스
│   └── jdbc-bridge.jar       # Rust 바이너리에 내장되는 15 KB 사전 컴파일 워커
├── src/
│   ├── main.rs               # 진입점: 설정 로드 및 MCP stdio 서버 실행
│   ├── config.rs             # 환경 변수/CLI 파싱, 허용·차단 목록, 마스킹·JDBC 설정
│   ├── masking.rs            # 조회 결과 민감정보 마스킹 엔진 (컬럼 + 패턴 + 재귀 JSON)
│   ├── redact.rs             # 오류 민감정보 스크러버 (URL, 비밀번호, 호스트, IP, 경로)
│   ├── dbeaver/
│   │   ├── crypto.rs         # DBeaver credentials-config.json AES-128-CBC 복호화
│   │   ├── drivers.rs        # drivers.xml 파서, JRE 자동 탐색 및 dialect.json 로더
│   │   ├── url.rs            # PostgreSQL / MySQL / Oracle / SQL Server / SQLite URL 파서
│   │   └── workspace.rs      # 멀티 프로젝트 스캐너, 충돌 해소 및 프라이버시 안전 목록
│   ├── guard/
│   │   ├── lexical.rs        # 1단계 어휘 스캐너 (단일 문장, 주석, q-인용, [식별자])
│   │   ├── syntax.rs         # 2단계 sqlparser AST 방문자 (테이블 함수·잠금 힌트 포함)
│   │   └── dialects.rs       # 데이터베이스 방언별 금지 함수 레지스트리
│   ├── db/
│   │   ├── postgres.rs       # 순수 Rust PostgreSQL 읽기 전용 실행기
│   │   ├── mysql.rs          # 순수 Rust MySQL 읽기 전용 실행기 (텍스트 프로토콜 폴백 포함)
│   │   ├── oracle.rs         # 순수 Rust Oracle 읽기 전용 실행기 (Service Name / SID / TNS)
│   │   ├── sqlserver.rs      # 순수 Rust SQL Server 읽기 전용 실행기 (TDS 7.4/8.0)
│   │   ├── sqlite.rs         # 네이티브 SQLite 읽기 전용 실행기 (SQLITE_OPEN_READONLY)
│   │   ├── jdbc.rs           # 범용 JDBC Bridge 실행기 (stdin JSON 파이프 + 타임아웃)
│   │   └── value.rs          # 문자열/바이트 절단 및 정밀 Decimal JSON 변환
│   ├── ssh/
│   │   └── mod.rs            # 순수 Rust 단일/멀티홉 SSH 터널 (`127.0.0.1:0` 포워더)
│   └── mcp/
│       └── mod.rs            # MCP JSON-RPC 2.0 stdio 전송 계층 및 도구 핸들러
└── tests/
    ├── engines_e2e.rs        # 네이티브 SQLite, SQL Server 및 실제 JVM JDBC Bridge E2E 테스트
    ├── mcp_privacy_e2e.rs    # 제로 리크 프라이버시 및 실제 바이너리 stdio E2E 테스트
    └── ssh_tunnel_e2e.rs     # 인프로세스 1홉·2홉 SSH 포워딩 E2E 테스트
```

---

## 크레딧 및 라이선스

- [FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp), [dbeaver-config](https://github.com/FelipeFlohr/dbeaver-config), [dbpeek](https://github.com/FelipeFlohr/dbpeek)에서 영감을 받았습니다.
- [MIT 라이선스](LICENSE)로 배포됩니다.
