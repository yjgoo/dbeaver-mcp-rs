# dbeaver-mcp-rs

[![MCP Registry](https://img.shields.io/badge/MCP_Registry-io.github.yjgoo%2Fdbeaver--mcp--rs-2563EB?logo=modelcontextprotocol&logoColor=white)](https://registry.modelcontextprotocol.io/v0.1/servers/io.github.yjgoo%2Fdbeaver-mcp-rs/versions/latest)
[![Release](https://img.shields.io/github/v/release/yjgoo/dbeaver-mcp-rs?logo=github)](https://github.com/yjgoo/dbeaver-mcp-rs/releases)
[![CI](https://github.com/yjgoo/dbeaver-mcp-rs/actions/workflows/ci.yml/badge.svg)](https://github.com/yjgoo/dbeaver-mcp-rs/actions/workflows/ci.yml)
[![Rust](https://img.shields.io/badge/Rust-2024-DEA584?logo=rust&logoColor=black)](https://www.rust-lang.org/)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux-555555)](https://github.com/yjgoo/dbeaver-mcp-rs/releases)
[![License: MIT](https://img.shields.io/badge/License-MIT-22C55E)](LICENSE)

[English](README.md) | [Español](README.es.md) | [日本語](README.ja.md) | [한국어](README.ko.md) | **Русский** | [简体中文](README.zh-CN.md)

> **`rs` = Rust & Security** — [MCP (Model Context Protocol)](https://modelcontextprotocol.io/)-сервер на Rust с приоритетом конфиденциальности и безопасности. Позволяет ИИ-инструментам выполнять строго **SQL-запросы только для чтения** через ваши локальные подключения [DBeaver](https://dbeaver.io/) — **нативно** для PostgreSQL, MySQL/MariaDB, Oracle, SQL Server и SQLite, плюс **универсальный JDBC Bridge** для ClickHouse, Postgres Pro, Greenplum, Firebird, IBM DB2, DuckDB, Trino и других СУБД DBeaver (включая многоступенчатые SSH-туннели) — **без передачи в LLM строк подключения, паролей и персональных данных/секретов из результатов запросов**.

Вдохновлён проектом [FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp) и переписан с нуля на Rust по гибридной архитектуре: чистые нативные Rust-драйверы для 5 основных СУБД (мгновенный старт без JVM и OCI), а для остальных баз — встроенный 15-килобайтный JDBC-воркер без внешних зависимостей, который по запросу переиспользует встроенную JRE и JAR-драйверы из `drivers.xml` DBeaver, при этом Rust остаётся единственным шлюзом безопасности и приватности.

---

## Установка через ИИ-агента

Используете **Claude Code**, **Codex**, **Antigravity** или **Cursor**? Просто отправьте агенту одну фразу:

```text
Помоги мне установить https://github.com/yjgoo/dbeaver-mcp-rs
```

Агент сам скачает подходящий бинарник со страницы [Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases), проверит `SHA256SUMS.txt` и добавит `dbeaver-mcp` в конфигурацию MCP. Для ручной установки перейдите к разделам [Быстрый старт](#быстрый-старт) или [Настройка ИИ-инструментов](#настройка-ии-инструментов).

---

## Почему `Rust & Security`?

| Аспект | Классический подход / оригинал | `dbeaver-mcp-rs` (**Rust & Security**) |
|---|---|---|
| **Утечка списка подключений** | Возвращает сырой JDBC `url` (если в URL есть пароль или внутренний IP/хост, они сразу попадают в контекст LLM) | **Приватность по архитектуре**: `ConnectionListing` содержит только `connectionName`, `project`, `name`, `dbType`, `available` и фиксированный enum `unavailableReason` — полей `url`, `host`, `port`, `password` просто не существует |
| **Приватность сообщений об ошибках** | Ошибки драйверов часто содержат `user@ip`, JDBC URL или локальные пути | **Сквозная очистка (`Redactor`)**: вырезает исходные URL, пароли (включая URL-кодированные), имена хостов, `IP:порт`, логины и локальные пути `DBeaverData`/SSH-ключей до отправки ответа |
| **Защита данных в результатах SQL** | Передаёт персональные данные, токены и секреты из строк БД напрямую в модель | **Автоматическое маскирование (`DataMasker`)**: включено по умолчанию (режим `standard`), скрывает колонки секретов и ПДн (паспорт, СНИЛС, ИНН, карты МИР/Visa/Mastercard по Luhn+BIN, телефоны, email, API-ключи, JWT, приватные ключи и вложенный JSON) |
| **Работа с учётными данными** | Расшифровывает файл учётных данных | Расшифровывает `credentials-config.json` (AES-128-CBC) строго в памяти и извлекает учётные данные из URL; собственные реализации `Debug` заменяют все секреты на `[REDACTED]` |
| **Защита «только чтение»** | 4 уровня защиты от записи | **4 полных уровня защиты** + блокировка исполняемых комментариев MySQL (`/*!...*/`), `INTO OUTFILE/DUMPFILE`, присваивания `:=`, `SHOW VARIABLES`, хинтов блокировки SQL Server (`WITH (UPDLOCK)`) и 100+ опасных функций |
| **Контроль области доступа** | Открывает все подключения рабочего пространства | Опциональные белый и чёрный списки через `DBEAVERMCP_ALLOWED_CONNECTIONS` и `DBEAVERMCP_DENIED_CONNECTIONS` |
| **Размер и запуск** | Сборка ~90 МБ (с JRE), 256 МБ heap по умолчанию | **Один нативный бинарник (~20 МБ)** — без JVM для PostgreSQL/MySQL/Oracle/SQL Server/SQLite; встроенная JRE DBeaver запускается только для остальных JDBC-баз |

---

## Поддерживаемые базы данных

| База данных | Движок | TLS | Примечания |
|---|---|---|---|
| **PostgreSQL / Postgres Pro** | **Нативный Rust** (`sqlx`) | `rustls` (`sslmode=disable/allow/prefer/require/verify-ca/verify-full`) | Принудительно включает `default_transaction_read_only=on`, `BEGIN TRANSACTION READ ONLY` и `SET LOCAL statement_timeout` |
| **MySQL / MariaDB** | **Нативный Rust** (`sqlx`) | `rustls` (`sslMode`, `useSSL`) | Принудительно включает `SET SESSION TRANSACTION READ ONLY` и `START TRANSACTION READ ONLY`; для `SHOW`/`DESCRIBE`/`EXPLAIN` автоматически использует текстовый протокол (без ошибки `ER_UNSUPPORTED_PS 1295`) |
| **Oracle** | **Нативный Rust** (`oracle-rs`) | `rustls` (`TCPS` / `ssl=true`) | Чистый Rust TNS/TTC thin-драйвер (**без Oracle Instant Client / OCI**); поддержка Service Name, SID и TNS-дескрипторов; `SET TRANSACTION READ ONLY`, ограниченное чтение LOB и `ROLLBACK` |
| **SQL Server** | **Нативный Rust** (`tiberius`) | `rustls` (TDS 7.4 / TDS 8.0 `encrypt=strict`, `trustServerCertificate`) | Чистый Rust TDS-драйвер; задаёт `ApplicationIntent=ReadOnly`, `SET ROWCOUNT`, `BEGIN TRANSACTION` + `ROLLBACK`; поддерживает именованные экземпляры (`host\SQLEXPRESS`) и URL `jtds` |
| **SQLite** | **Нативный Rust** (`sqlx`) | Локальный файл | Открытие на уровне ОС `SQLITE_OPEN_READONLY` + `PRAGMA query_only = ON` + `BEGIN`/`ROLLBACK`; сохранённый пароль не требуется, путь к файлу не раскрывается |
| **Другие JDBC-базы DBeaver** *(ClickHouse, Greenplum, Firebird, IBM DB2, DuckDB, Trino, Snowflake и др.)* | **Универсальный JDBC Bridge** *(Гибрид)* | Управляется JDBC-драйвером | Использует встроенную JRE DBeaver и JAR из `drivers.xml` (либо `databases/<provider>/` + декларативный `dialect.json`); Rust контролирует все SQL-фильтры, SSH-туннели, очистку ошибок и маскирование ПДн |
| **Подключения через SSH-туннель** | **Нативный Rust** (`russh`) | Чистый Rust `russh` (`ring`) | Работает для нативных и JDBC-подключений: пароль, `keyboard-interactive`, приватные ключи (OpenSSH/PEM/PKCS#8/PuTTY `.ppk`), SSH-агенты (`SSH_AUTH_SOCK`, Windows OpenSSH Agent, Pageant) и цепочки jump-серверов |

---

## Архитектура безопасности

### 1. Приватность по архитектуре

- **Минимальная схема списка**: `list_available_connections` возвращает только идентификаторы и статус доступности:
  ```json
  {
    "connections": [
      {
        "connectionName": "billing-stage",
        "project": "General",
        "name": "billing-stage",
        "dbType": "postgresql",
        "available": true
      }
    ]
  }
  ```
- **Разрешение совпадений имён между проектами**: полностью соответствует правилам DBeaver:
  - Уникальное имя → `<name>`
  - Совпадение в разных проектах → `<project>/<name>`
  - Совпадение внутри одного проекта → `<project>/<name> [<id>]`
- **Автоматическая очистка ошибок**: любая ошибка подключения, авторизации или выполнения проходит через `Redactor::scrub` — удаляются URL, пароли, хосты, логины, `IP:порт` и пути `DBeaverData`/SSH-ключей.

### 2. Четырёхуровневая защита SQL «только чтение»

Каждый запрос проходит четыре независимых барьера:

1. **Лексический барьер (Lexical Guard)**:
   - Строго один SQL-оператор на элемент списка (допускается максимум одна завершающая `;`, многооператорные инъекции блокируются).
   - Блокирует незакрытые строки/идентификаторы/комментарии, вложенные блочные комментарии (`/* /* ... */ */`), неоднозначность `//` и исполняемые комментарии MySQL (`/*!50000 ... */`).
   - Первое ключевое слово обязано быть одним из: `SELECT`, `WITH`, `EXPLAIN`, `SHOW`, `VALUES`, `DESCRIBE`, `DESC`.
2. **AST-анализатор синтаксиса (`sqlparser`)**:
   - Разбирает SQL с учётом диалекта (`PostgreSqlDialect`, `MySqlDialect`, `MsSqlDialect`, `SQLiteDialect`, `GenericDialect`) и рекурсивно проверяет операторы, выражения и табличные функции.
   - Блокирует любые DML/DDL/управление транзакциями/сессией и модифицирующие CTE (`WITH d AS (DELETE ... RETURNING *) SELECT * FROM d`).
   - Блокирует конструкции блокировки (`FOR UPDATE`, `FOR SHARE`, `LOCK IN SHARE MODE`), хинты SQL Server (`WITH (UPDLOCK / XLOCK / HOLDLOCK / TABLOCKX / SERIALIZABLE)`), `SELECT ... INTO` / `INTO OUTFILE` / `INTO DUMPFILE`, присваивание `:=`, `NEXTVAL` и `SHOW VARIABLES`.
   - Блокирует опасные скалярные и табличные функции (включая вызовы со схемой, например `pg_catalog.pg_read_file`):
     - **PostgreSQL**: 100+ функций (`pg_read_file`, `pg_terminate_backend`, `dblink*`, `lo_*`, `set_config`, `current_setting`, `pg_advisory_lock*`, `query_to_xml*`, `pg_sleep*`, `nextval`, `setval`).
     - **MySQL**: `load_file`, `get_lock`, `release_lock`, `release_all_locks`, `is_free_lock`, `is_used_lock`, `sleep`, `benchmark`, `sys_exec`, `sys_eval` и функции ожидания репликации/GTID.
     - **Oracle**: 60+ опасных пакетов и функций (`utl_http.*`, `utl_tcp.*`, `utl_smtp.*`, `utl_file.*`, `dbms_sql.*`, `dbms_xmlgen.*`, `dbms_lock.*`, `dbms_pipe.*`, `dbms_aq.*`, `dbms_java.*`, `bfilename`, `httpuritype`).
     - **SQL Server**: `OPENROWSET`, `OPENDATASOURCE`, `OPENQUERY`, `xp_*`, `sp_oa*`, `sp_configure`, `sp_executesql`, `fn_dblog`, `fn_get_audit_file`, `WAITFOR`.
     - **SQLite**: `load_extension`, `fts3_tokenizer`, `readfile`, `writefile`, `edit`, `sqlar_*` (плюс `PRAGMA`/`ATTACH`/`VACUUM` блокируются на уровне 1).
     - **JDBC Bridge**: базовый междиалектный чёрный список + встроенные правила для ClickHouse (`url`/`s3`/`remote`/`file`/`executable`) и DuckDB (`read_csv`/`read_parquet`/`glob`/`http_get`) + пользовательские `forbiddenFunctions` из `dialect.json`.
3. **Принудительный режим только чтения на уровне СУБД**:
   - **PostgreSQL**: `default_transaction_read_only=on`, `BEGIN TRANSACTION READ ONLY` и `SET LOCAL statement_timeout`.
   - **MySQL**: `SET SESSION TRANSACTION READ ONLY`, `START TRANSACTION READ ONLY` и `SET SESSION max_execution_time`.
   - **Oracle**: `SET TRANSACTION READ ONLY` на каждый запрос (плюс поддержка `q'[...]'` и ограниченное чтение LOB).
   - **SQL Server**: TDS `ApplicationIntent=ReadOnly`, явный `BEGIN TRANSACTION` и серверный `SET ROWCOUNT <maxRows+1>`.
   - **SQLite**: системный флаг `SQLITE_OPEN_READONLY` (`read_only(true)`, `create_if_missing(false)`) и `PRAGMA query_only = ON`.
   - **JDBC Bridge**: `conn.setReadOnly(true)`, `conn.setAutoCommit(false)`, опциональный `readOnlyTransactionSql`, `stmt.setMaxRows`, `stmt.setQueryTimeout` и ограниченное чтение `Blob`/`Clob`.
4. **Обязательный `ROLLBACK` и лимиты ресурсов**:
   - На каждый вызов открывается свежее соединение; после каждого запроса безусловно выполняется `ROLLBACK`, затем соединение закрывается.
   - Ограничены общее время вызова (по умолчанию 30 с), число строк (по умолчанию 200, максимум 5000) и размер ячейки (65 536 символов или байт до Base64).

### 3. Универсальный JDBC Bridge и расширения `databases/`

Для СУБД сверх 5 нативных Rust-движков (ClickHouse, Greenplum, Firebird, IBM DB2, DuckDB, Trino и т. д.) `dbeaver-mcp-rs` по запросу запускает встроенный 15-килобайтный Java 17+ микро-воркер без зависимостей (`jdbc-bridge.jar`):

- **Без лишних установок**: автоматически находит встроенную JRE DBeaver (с переходом на `JAVA_HOME` / `PATH`) и загружает JAR-файлы из `drivers.xml` DBeaver (`${drivers_home}` / `${dbeaver_home}`).
- **Изоляция секретов**: JDBC URL и пароль передаются исключительно через **JSON-поток stdin** (никогда через аргументы CLI или переменные окружения). Все ошибки очищаются `Redactor`, а все строки маскируются `DataMasker`.
- **Опциональная папка `databases/`**: положите собственные JAR-драйверы и строго **декларативный `dialect.json`** (без Groovy и выполнения произвольного кода) в `<папка_бинарника>/databases/<provider>/` или `<provider>/<driver>/` (или задайте `DBEAVERMCP_DATABASES_DIR`):
  ```json
  {
    "driverClass": "com.clickhouse.jdbc.ClickHouseDriver",
    "forbiddenFunctions": ["custom_internal_fn"],
    "connectionProperties": { "socket_timeout": "15000" }
  }
  ```

### 4. Приватные SSH-туннели

Поддерживаются все параметры вкладки **SSH** в DBeaver:

- **Аутентификация**: пароль (с резервным `keyboard-interactive`), файлы или встроенные приватные ключи (OpenSSH Ed25519/RSA/ECDSA, PEM, PKCS#8, PuTTY `.ppk`, с парольной фразой или без) и SSH-агенты (`SSH_AUTH_SOCK`, Windows OpenSSH Agent `\\.\pipe\openssh-ssh-agent`, Pageant).
- **Многоступенчатые jump-серверы**: последовательное туннелирование (`jumpServer0` → `jumpServer1` → ... → финальный бастион → БД).
- **Изоляция на `127.0.0.1` и запрет отката**: каждый вызов открывает временный порт на `127.0.0.1` и закрывает его до возврата результата. При сбое SSH сервер **никогда** не пытается подключиться к БД напрямую.
- **Ошибки без утечек**: в ошибках указывается только номер шага (`SSH hop 1: authentication failed`) — хосты, логины, пароли и пути ключей не раскрываются.

### 5. Автоматическое маскирование чувствительных данных

Включено по умолчанию (`DBEAVERMCP_MASKING_MODE=standard`). Каждая ячейка проходит двухслойную проверку:

- **Слой A — по имени колонки** (`snake_case`, `camelCase`, префиксы таблиц, русские и английские имена в любом регистре; метаданные `_at`, `_count`, `_verified`, `is_*` не затрагиваются):
  - **Секреты и пароли** (`пароль`, `секрет`, `токен`, `приватный_ключ`, `password`, `secret`, `api_key`, `access_token`, `private_key`, `cvv` и др.) → `[REDACTED]`
  - **Телефон** (`телефон`, `мобильный`, `сотовый`, `phone` — напр. `+7 916 123-45-67`) → `+791****4567`
  - **Электронная почта** (`почта`, `эл_почта`, `email` — напр. `ivan.petrov@example.ru`) → `i***@example.ru`
  - **Документы** (`паспорт`, `снилс`, `инн` — напр. `4510 123456`) → `4510***3456`
  - **Банковская карта / счёт** (`номер_карты`, `банковская_карта`, `счёт`, `iban` — напр. МИР `2202 2006 1234 5678`) → `2202********5678`
  - **ФИО / владелец** (`фио`, `полное_имя`, `получатель`, `владелец` — напр. `Иван Петров`) → `И*** П***`
  - **Адрес** (`адрес`, `прописка` — напр. `ул. Тверская, д. 12, Москва`) → `ул. Тв****`
- **Слой B — по шаблонам значений и рекурсивный JSON** (ловит ПДн даже при псевдонимах вида `SELECT телефон AS col1` и внутри `JSON`/`JSONB`/`TEXT`):
  - Приватные ключи PEM, JWT, API/облачные ключи (`sk-`, `AKIA...`, `ghp_...`, `AIza...`, `Bearer ...`), URL баз данных и `password=...`
  - Email-адреса и платёжные карты с проверкой **Luhn + BIN** (МИР, Visa, Mastercard, UnionPay, Amex, Discover, JCB), без ложных срабатываний на длинных числовых ID
  - Рекурсивное сканирование ключей и значений в нативном `JSON`/`JSONB` и JSON-строках внутри `TEXT`/`VARCHAR`
- **Режимы и настройка**:
  - `standard` *(по умолчанию)*: все перечисленные правила
  - `strict`: дополнительно маскирует колонки `username`/`nickname`/`ip` и IPv4-адреса (`192.168.10.20` → `192.168.*.*`)
  - `off`: отключает маскирование
  - Настраивается через `DBEAVERMCP_MASKING_EXTRA_COLUMNS`, `DBEAVERMCP_MASKING_ALLOW_COLUMNS`, `DBEAVERMCP_MASKING_EXTRA_REGEX`. При срабатывании ответ содержит `"maskedValues": <число>`.

### 6. Ограничения ответственности

Защита на уровне приложения не заменяет разграничение прав в самой СУБД:

- **Права учётной записи БД**: лучшая гарантия — использовать пользователя БД с правом **только `SELECT`** на разрешённые таблицы.
- **Пользовательские функции (UDF) с побочными эффектами**: статический список не может знать все кастомные UDF — не выдавайте на них `EXECUTE` пользователю для чтения.
- **Специфичные бизнес-поля**: для нестандартных секретных полей настройте `DBEAVERMCP_MASKING_EXTRA_COLUMNS` или `DBEAVERMCP_MASKING_EXTRA_REGEX`.
- **Отображаемые имена подключений**: если в DBeaver подключение названо реальным доменом сервера, переименуйте его в DBeaver в нейтральный псевдоним (например, `prod-analytics`).

---

## Быстрый старт

### Вариант 1: Скачать готовый бинарник (рекомендуется)

Скачайте архив для вашей ОС со страницы [Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases):

- macOS Apple Silicon (ARM64): `dbeaver-mcp-rs-<version>-macos-arm64.tar.gz`
- macOS Intel (x64): `dbeaver-mcp-rs-<version>-macos-x64.tar.gz`
- Linux x64: `dbeaver-mcp-rs-<version>-linux-x64.tar.gz`
- Windows x64: `dbeaver-mcp-rs-<version>-windows-x64.zip`

Каждый релиз включает `SHA256SUMS.txt` для проверки контрольных сумм. Распакуйте архив и укажите путь к `dbeaver-mcp-rs` (macOS/Linux) или `dbeaver-mcp-rs.exe` (Windows) в конфигурации ИИ-клиента.

### Вариант 2: Сборка из исходников

#### Требования
- Инструментарий Rust (`edition = 2024`, проверено на Rust 1.93.0)
- Локальный DBeaver с сохранёнными подключениями

#### Сборка и тесты

```bash
# Запуск всех модульных тестов и E2E-тестов приватности/SSH/движков (используются временные каталоги; реальный DBeaverData не читается)
cargo test

# Сборка оптимизированного release-бинарника
cargo build --release
```

Готовый файл:
- Linux / macOS: `target/release/dbeaver-mcp-rs`
- Windows: `target\release\dbeaver-mcp-rs.exe`

### Автоматический выпуск релизов (GitHub Actions)

Пуш любого semver-тега (`v*`) автоматически запускает тесты на Windows/Linux/macOS, собирает архивы для 4 платформ, формирует `SHA256SUMS.txt` и публикует GitHub Release:

```bash
git tag -a v0.4.0 -m "Release v0.4.0"
git push origin v0.4.0
```

Также доступна ручная публикация через вкладку **Actions → Release → Run workflow**.

---

## Настройка ИИ-инструментов

### Claude Code

```bash
# Linux / macOS
claude mcp add --scope user --transport stdio dbeaver-mcp -- /opt/dbeaver-mcp-rs/dbeaver-mcp-rs

# Windows (PowerShell)
claude mcp add --scope user --transport stdio dbeaver-mcp -- "C:\Tools\dbeaver-mcp-rs\dbeaver-mcp-rs.exe"
```

### Antigravity

Отредактируйте `~/.gemini/config/mcp_config.json`:

```json
{
  "mcpServers": {
    "dbeaver-mcp": {
      "command": "/opt/dbeaver-mcp-rs/dbeaver-mcp-rs",
      "env": {
        "DBEAVERMCP_ALLOWED_CONNECTIONS": "billing-stage,analytics-ch",
        "DBEAVERMCP_QUERY_TIMEOUT_SECONDS": "15",
        "DBEAVERMCP_MASKING_MODE": "standard",
        "DBEAVERMCP_MASKING_EXTRA_COLUMNS": "salary,ogrn"
      }
    }
  }
}
```

*(В Windows экранируйте обратные слеши: `"C:\\Tools\\dbeaver-mcp-rs\\dbeaver-mcp-rs.exe"`.)*

### Cursor

Добавьте ту же секцию `mcpServers` в `~/.cursor/mcp.json`.

### Codex CLI

Добавьте в `~/.codex/config.toml`:

```toml
[mcp_servers.dbeaver-mcp]
command = "/opt/dbeaver-mcp-rs/dbeaver-mcp-rs"
```

---

## Инструменты MCP

### `list_available_connections`

Без аргументов. Читает рабочее пространство DBeaver динамически при каждом вызове (перезапуск не нужен) и возвращает только безопасные метаданные:

| Поле | Значение |
|---|---|
| `connectionName` | Уникальный идентификатор для передачи в `execute_read_only_query` |
| `project` | Имя проекта в DBeaver |
| `name` | Отображаемое имя подключения в DBeaver |
| `dbType` | `postgresql`, `mysql`, `oracle`, `sqlserver`, `sqlite`, `jdbc` или `unsupported` |
| `available` | Доступно ли подключение для запросов |
| `unavailableReason` | Только если недоступно: `CREDENTIALS_NOT_SAVED`, `UNSUPPORTED_DATABASE`, `DRIVER_NOT_FOUND`, `JAVA_NOT_FOUND`, `SSH_CREDENTIALS_NOT_SAVED`, `SSH_KEY_NOT_FOUND`, `SSH_AGENT_NOT_FOUND`, `INVALID_CONFIGURATION` |

### `execute_read_only_query`

| Параметр | Обязателен | По умолчанию | Значение |
|---|---|---|---|
| `connectionName` | Да | — | Значение `connectionName` из `list_available_connections` |
| `statements` | Да | — | Массив SQL-запросов, **по одному оператору в элементе**, выполняются по порядку (макс. 50) |
| `timeoutInSeconds` | Нет | `30` | Общий таймаут вызова в секундах вместе с подключением (`1..=настроенный максимум`) |
| `maxRows` | Нет | `200` | Максимум строк на один запрос (`1..=5000`) |

Возвращает компактный JSON с отдельным результатом на каждый запрос (ошибка в одном запросе не прерывает остальные); при маскировании добавляется поле `maskedValues`:

```json
{
  "results": [
    {
      "columns": ["id", "ФИО", "Телефон", "Почта", "Паспорт", "status"],
      "rows": [
        [1, "И*** П***", "+791****4567", "i***@example.ru", "4510***3456", "ACTIVE"],
        [2, "А*** С***", "+792****8901", "a***@example.ru", "4015***9876", "PENDING"]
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

## Конфигурация

Все параметры задаются через переменные окружения или CLI-флаги `--ключ=значение` (флаги имеют приоритет):

| Переменная окружения | CLI-флаг | По умолчанию | Описание |
|---|---|---|---|
| `DBEAVERMCP_DBEAVER_WORKSPACE_DIR` | `--dbeavermcp.dbeaver.workspace-dir` / `--workspace-dir` | Стандартный `workspace6` DBeaver | Путь к рабочему пространству DBeaver |
| `DBEAVERMCP_ALLOWED_CONNECTIONS` | `--allowed-connections` | *(не задано = все)* | Белый список подключений через запятую (`connectionName`, `name`, `project/name`) |
| `DBEAVERMCP_DENIED_CONNECTIONS` | `--denied-connections` | *(пусто)* | Чёрный список подключений через запятую (приоритет выше белого) |
| `DBEAVERMCP_QUERY_DEFAULT_MAX_ROWS` | `--dbeavermcp.query.default-max-rows` | `200` | Значение `maxRows` по умолчанию |
| `DBEAVERMCP_QUERY_MAX_ROWS_CEILING` | `--dbeavermcp.query.max-rows-ceiling` | `5000` | Максимально допустимый `maxRows` |
| `DBEAVERMCP_QUERY_TIMEOUT_SECONDS` | `--dbeavermcp.query.timeout-seconds` | `30` | Таймаут вызова по умолчанию и максимум (секунды) |
| `DBEAVERMCP_SSH_CONNECT_TIMEOUT_SECONDS` | `--dbeavermcp.ssh.connect-timeout-seconds` | `15` | Таймаут подключения/аутентификации на каждый SSH-шаг (секунды) |
| `DBEAVERMCP_MASKING_MODE` | `--dbeavermcp.masking.mode` / `--masking-mode` | `standard` | Режим маскирования: `standard`, `strict` или `off` |
| `DBEAVERMCP_MASKING_EXTRA_COLUMNS` | `--dbeavermcp.masking.extra-columns` / `--masking-extra-columns` | *(пусто)* | Дополнительные колонки/подстроки (через запятую) для замены на `[REDACTED]` |
| `DBEAVERMCP_MASKING_ALLOW_COLUMNS` | `--dbeavermcp.masking.allow-columns` / `--masking-allow-columns` | *(пусто)* | Колонки-исключения (не маскируются) |
| `DBEAVERMCP_MASKING_EXTRA_REGEX` | `--dbeavermcp.masking.extra-regex` / `--masking-extra-regex` | *(пусто)* | Пользовательские регулярные выражения (разделитель `;;`) |
| `DBEAVERMCP_QUERY_MAX_STATEMENTS` | `--dbeavermcp.query.max-statements` | `50` | Максимум запросов за один вызов |
| `DBEAVERMCP_QUERY_MAX_VALUE_LENGTH` | `--dbeavermcp.query.max-value-length` | `65536` | Максимум символов (или байт до Base64) в одной ячейке |
| `DBEAVERMCP_JDBC_BRIDGE_ENABLED` | `--dbeavermcp.jdbc.enabled` / `--jdbc-bridge-enabled` | `true` | Включить (`true`) или отключить (`false`) универсальный JDBC Bridge |
| `DBEAVERMCP_DBEAVER_HOME` | `--dbeavermcp.dbeaver.home` / `--dbeaver-home` | *(автоопределение)* | Каталог установки DBeaver (`${dbeaver_home}` и поиск встроенной JRE) |
| `DBEAVERMCP_DBEAVER_DRIVERS_HOME` | `--dbeavermcp.dbeaver.drivers-home` / `--dbeaver-drivers-home` | Стандартная папка `drivers` DBeaver | Переопределение `${drivers_home}` с загруженными JDBC JAR |
| `DBEAVERMCP_DBEAVER_DRIVERS_FILE` | `--dbeavermcp.dbeaver.drivers-file` / `--dbeaver-drivers-file` | `<workspace>/.metadata/.config/drivers.xml` | Путь к файлу `drivers.xml` DBeaver |
| `DBEAVERMCP_JAVA_PATH` | `--dbeavermcp.java.path` / `--java-path` | *(JRE DBeaver → `JAVA_HOME` → `PATH`)* | Путь к исполняемому файлу Java для JDBC Bridge |
| `DBEAVERMCP_DATABASES_DIR` | `--dbeavermcp.databases-dir` / `--databases-dir` | `<dir_бинарника>/databases` | Опциональная папка `<provider>[/<driver>]/` для JAR и `dialect.json` |

---

## Структура проекта

```text
dbeaver-mcp-rs/
├── .github/workflows/
│   ├── ci.yml                # Кроссплатформенный CI (Windows / Linux / macOS)
│   └── release.yml           # Автоматические GitHub Releases для 4 платформ + SHA256SUMS.txt
├── Cargo.toml
├── README.md                 # Документация на английском
├── README.es.md              # Документация на испанском
├── README.ja.md              # Документация на японском
├── README.ko.md              # Документация на корейском
├── README.ru.md              # Документация на русском
├── README.zh-CN.md           # Документация на китайском (упрощённом)
├── jdbc-bridge/
│   ├── JdbcBridge.java       # Исходный код Java 17+ JDBC-воркера без зависимостей
│   └── jdbc-bridge.jar       # Предкомпилированный воркер (15 КБ), встроенный в бинарник Rust
├── src/
│   ├── main.rs               # Точка входа: загрузка конфигурации и запуск MCP stdio-сервера
│   ├── config.rs             # Переменные окружения, CLI-флаги, списки доступа, маскирование и JDBC
│   ├── masking.rs            # Движок маскирования результатов (колонки + шаблоны + JSON)
│   ├── redact.rs             # Очистка ошибок от секретов (URL, пароли, хосты, IP, пути)
│   ├── dbeaver/
│   │   ├── crypto.rs         # Расшифровка credentials-config.json (AES-128-CBC)
│   │   ├── drivers.rs        # Парсер drivers.xml, автопоиск JRE и загрузка dialect.json
│   │   ├── url.rs            # Парсер URL для PostgreSQL / MySQL / Oracle / SQL Server / SQLite
│   │   └── workspace.rs      # Сканер проектов DBeaver, дедупликация имён и приватный список
│   ├── guard/
│   │   ├── lexical.rs        # Уровень 1: лексический сканер (один оператор, комментарии, q-строки, [идентификаторы])
│   │   ├── syntax.rs         # Уровень 2: AST-визитор sqlparser (табличные функции и хинты блокировки)
│   │   └── dialects.rs       # Реестры запрещённых функций по диалектам
│   ├── db/
│   │   ├── postgres.rs       # Нативный Rust-исполнитель PostgreSQL только для чтения
│   │   ├── mysql.rs          # Нативный Rust-исполнитель MySQL (с текстовым протоколом)
│   │   ├── oracle.rs         # Нативный Rust-исполнитель Oracle (Service Name / SID / TNS)
│   │   ├── sqlserver.rs      # Нативный Rust-исполнитель SQL Server (TDS 7.4/8.0)
│   │   ├── sqlite.rs         # Нативный исполнитель SQLite (SQLITE_OPEN_READONLY)
│   │   ├── jdbc.rs           # Диспетчер универсального JDBC Bridge (stdin JSON + таймауты)
│   │   └── value.rs          # Усечение строк/байт и точное форматирование Decimal
│   ├── ssh/
│   │   └── mod.rs            # Чистый Rust SSH-туннель (1 и более хопов, `127.0.0.1:0`)
│   └── mcp/
│       └── mod.rs            # Транспорт MCP JSON-RPC 2.0 stdio и обработчики инструментов
└── tests/
    ├── engines_e2e.rs        # E2E-тесты нативных SQLite, SQL Server и реального JVM JDBC Bridge
    ├── mcp_privacy_e2e.rs    # E2E-тесты отсутствия утечек и stdio-протокола реального бинарника
    └── ssh_tunnel_e2e.rs     # Внутрипроцессные E2E-тесты 1- и 2-хоповых SSH-туннелей
```

---

## Благодарности и лицензия

- Вдохновлено проектами [FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp), [dbeaver-config](https://github.com/FelipeFlohr/dbeaver-config) и [dbpeek](https://github.com/FelipeFlohr/dbpeek).
- Распространяется под лицензией [MIT](LICENSE).
