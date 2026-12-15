# dbeaver-mcp-rs

[English](README.md) | **Español** | [简体中文](README.zh-CN.md)

> **`rs` = Rust & Security** — Un servidor [MCP (Model Context Protocol)](https://modelcontextprotocol.io/) escrito en Rust puro y enfocado en privacidad y seguridad, que permite a herramientas de IA ejecutar consultas **SQL estrictamente de solo lectura** usando tus conexiones locales de [DBeaver](https://dbeaver.io/) (PostgreSQL, MySQL y Oracle, incluidos túneles SSH multisalto) **sin exponer URLs de conexión, credenciales ni datos personales/secretos de los resultados al LLM**.

Inspirado en [FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp) y reescrito desde cero en Rust: un único binario nativo autónomo, arranque instantáneo, sin JVM ni Oracle Instant Client/OCI, y con privacidad garantizada en el listado de conexiones, el saneamiento de errores y el enmascaramiento de resultados.

---

## Instalación con un Agente de IA

¿Usas **Claude Code**, **Codex**, **Antigravity** o **Cursor**? Solo envía este mensaje a tu agente:

```text
Ayúdame a instalar https://github.com/yjgoo/dbeaver-mcp-rs
```

El agente descargará el binario precompilado correspondiente a tu sistema desde [Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases), verificará `SHA256SUMS.txt` y configurará `dbeaver-mcp` automáticamente en tu cliente MCP. Si prefieres hacerlo manualmente, ve a [Inicio rápido](#inicio-rápido) o [Configuración en herramientas de IA](#configuración-en-herramientas-de-ia).

---

## ¿Por qué `Rust & Security`?

| Aspecto | Enfoque tradicional / original | `dbeaver-mcp-rs` (**Rust & Security**) |
|---|---|---|
| **Exposición del listado de conexiones** | Devuelve la `url` JDBC completa (si la URL incluye contraseña o un host/IP interno, entra tal cual al contexto del LLM) | **Privacidad por diseño**: `ConnectionListing` solo expone `connectionName`, `project`, `name`, `dbType`, `available` y un enum fijo `unavailableReason`; los campos `url`, `host`, `port` y `password` ni siquiera existen en la estructura |
| **Privacidad en mensajes de error** | Los errores del driver suelen mostrar `usuario@ip`, URLs JDBC o rutas locales | **Saneamiento integral (`Redactor`)**: elimina URLs originales, contraseñas en texto plano o codificadas, nombres de host, `IP:puerto`, usuarios y rutas locales de DBeaver o llaves SSH antes de responder |
| **Privacidad de resultados SQL** | Envía datos personales, tokens y secretos de las filas directamente al modelo | **Enmascaramiento automático (`DataMasker`)**: activado por defecto (modo `standard`), oculta columnas de secretos y datos personales (DNI, NIE, CURP, pasaporte, IBAN, tarjetas verificadas con Luhn, teléfonos, correos, claves API, JWT, llaves privadas y JSON anidado) |
| **Manejo de credenciales** | Descifra el archivo de credenciales | Descifra `credentials-config.json` (AES-128-CBC) exclusivamente en memoria y resuelve credenciales incrustadas en la URL; implementaciones `Debug` redactadas (`[REDACTED]`) sin volcado de secretos en logs |
| **Protección de solo lectura** | Protección en 4 capas | **4 capas completas de solo lectura**, bloqueando además comentarios ejecutables de MySQL (`/*!...*/`), `INTO OUTFILE/DUMPFILE`, asignación `:=`, `SHOW VARIABLES` y más de 100 funciones peligrosas |
| **Control de alcance** | Expone todas las conexiones del workspace | Listas blancas y negras opcionales con `DBEAVERMCP_ALLOWED_CONNECTIONS` y `DBEAVERMCP_DENIED_CONNECTIONS` |
| **Huella en disco y arranque** | Paquete ~90 MB (con JRE) y 256 MB de heap por defecto | **Binario nativo único (~16 MB)**, Rust puro (sin JVM ni Oracle Instant Client / OCI) |

---

## Bases de datos compatibles

| Base de datos | Estado | TLS | Notas |
|---|---|---|---|
| **PostgreSQL** | Compatible | `rustls` (`sslmode=disable/allow/prefer/require/verify-ca/verify-full`) | Fuerza `default_transaction_read_only=on`, `BEGIN TRANSACTION READ ONLY` y `SET LOCAL statement_timeout` |
| **MySQL / MariaDB** | Compatible | `rustls` (`sslMode`, `useSSL`) | Fuerza `SET SESSION TRANSACTION READ ONLY` y `START TRANSACTION READ ONLY`; usa protocolo de texto automáticamente para `SHOW`/`DESCRIBE`/`EXPLAIN` (evitando `ER_UNSUPPORTED_PS 1295`) |
| **Oracle** | Compatible | `rustls` (`TCPS` / `ssl=true`) | Driver thin TNS/TTC en Rust puro (`oracle-rs`, **sin Oracle Instant Client ni OCI**); soporta Service Name, SID y descriptores TNS; fuerza `SET TRANSACTION READ ONLY`, lectura acotada de LOB y `ROLLBACK` |
| **Conexiones por túnel SSH** | Compatible | `russh` en Rust puro (`ring`) | Contraseña, `keyboard-interactive`, clave privada (OpenSSH/PEM/PKCS#8/PuTTY `.ppk`, con o sin frase de paso), agente SSH (`SSH_AUTH_SOCK`, Windows OpenSSH Agent, Pageant) y servidores de salto encadenados |
| **Otras bases de datos** | Aún no compatible | — | Se reportan como `UNSUPPORTED_DATABASE` |

---

## Arquitectura de seguridad

### 1. Privacidad por diseño

- **Esquema mínimo de listado**: `list_available_connections` devuelve únicamente identidad y disponibilidad:
  ```json
  {
    "connections": [
      {
        "connectionName": "facturacion-dev",
        "project": "General",
        "name": "facturacion-dev",
        "dbType": "postgresql",
        "available": true
      }
    ]
  }
  ```
- **Desambiguación multiproyecto**: Sigue las mismas reglas del workspace de DBeaver:
  - Nombre único globalmente → `<name>`
  - Duplicado entre proyectos → `<project>/<name>`
  - Duplicado dentro del mismo proyecto → `<project>/<name> [<id>]`
- **Saneamiento automático de errores**: Cualquier fallo de conexión, autenticación o consulta pasa por `Redactor::scrub` para eliminar URLs, credenciales, hosts, usuarios, direcciones `IP:puerto` y rutas locales de `DBeaverData` o llaves SSH.

### 2. Protección SQL de solo lectura en 4 capas

Cada sentencia supera cuatro barreras independientes antes de devolver filas:

1. **Barrera léxica**:
   - Exige una sola sentencia por elemento (elimina como máximo un `;` final; rechaza múltiples sentencias).
   - Rechaza cadenas/identificadores/comentarios sin cerrar, comentarios de bloque anidados (`/* /* ... */ */`), ambigüedad `//` y comentarios condicionales ejecutables de MySQL (`/*!50000 ... */`).
   - La palabra clave inicial debe ser `SELECT`, `WITH`, `EXPLAIN`, `SHOW`, `VALUES`, `DESCRIBE` o `DESC`.
2. **Barrera sintáctica AST (`sqlparser`)**:
   - Analiza la consulta con `PostgreSqlDialect` o `MySqlDialect` e inspecciona recursivamente todo el árbol sintáctico.
   - Bloquea DML/DDL/control de transacciones/sesión y CTEs con escritura (p. ej., `WITH d AS (DELETE ... RETURNING *) SELECT * FROM d`).
   - Bloquea cláusulas de bloqueo (`FOR UPDATE`, `FOR SHARE`, `LOCK IN SHARE MODE`), `SELECT ... INTO` / `INTO OUTFILE` / `INTO DUMPFILE`, asignaciones `:=`, `NEXTVAL` y `SHOW VARIABLES`.
   - Bloquea funciones peligrosas específicas de cada motor (incluyendo nombres calificados como `pg_catalog.pg_read_file`):
     - **PostgreSQL**: más de 100 funciones como `pg_read_file`, `pg_terminate_backend`, `dblink*`, `lo_*`, `set_config`, `current_setting`, `pg_advisory_lock*`, `query_to_xml*`, `pg_sleep*`, `nextval` y `setval`.
     - **MySQL**: `load_file`, `get_lock`, `release_lock`, `release_all_locks`, `is_free_lock`, `is_used_lock`, `sleep`, `benchmark`, `sys_exec`, `sys_eval` y funciones de espera de replicación/GTID.
     - **Oracle**: más de 60 paquetes y funciones peligrosas como `utl_http.*`, `utl_tcp.*`, `utl_smtp.*`, `utl_file.*`, `utl_inaddr.*`, `dbms_sql.*`, `dbms_xmlgen.*`, `dbms_xmlstore.*`, `dbms_lock.*`, `dbms_pipe.*`, `dbms_aq.*`, `dbms_ldap.*`, `dbms_java.*`, `dbms_cloud.*`, `apex_web_service.*`, `bfilename` y `httpuritype`.
3. **Transacción de solo lectura en la base de datos**:
   - **PostgreSQL**: opción de sesión `default_transaction_read_only=on`, `BEGIN TRANSACTION READ ONLY` por sentencia y `SET LOCAL statement_timeout`.
   - **MySQL**: `SET SESSION TRANSACTION READ ONLY`, `START TRANSACTION READ ONLY` por sentencia y `SET SESSION max_execution_time`.
   - **Oracle**: `SET TRANSACTION READ ONLY` en cada sentencia (además de soporte para comillas alternativas `q'[...]'` y lectura acotada de LOB).
4. **Rollback obligatorio y límites de recursos**:
   - Cada llamada abre una conexión nueva, ejecuta `ROLLBACK` incondicionalmente tras cada sentencia y cierra la conexión al terminar.
   - Aplica tiempo límite total (30 s por defecto), límite de filas (200 por defecto, máximo 5000) y truncado por celda (65 536 caracteres o bytes antes de Base64).

### 3. Túneles SSH con privacidad garantizada

Las conexiones configuradas en la pestaña SSH de DBeaver funcionan de forma transparente:

- **Autenticación**: Contraseña (con respaldo `keyboard-interactive`), archivos de clave privada o claves incrustadas (OpenSSH Ed25519/RSA/ECDSA, PEM, PKCS#8 y PuTTY `.ppk`, con o sin frase de paso) y agentes SSH (`SSH_AUTH_SOCK`, Windows OpenSSH Agent y Pageant).
- **Servidores de salto multisalto**: Encadena los saltos configurados en DBeaver en orden (`jumpServer0`, `jumpServer1`, ... → bastión final → base de datos).
- **Aislamiento en loopback y sin conexión directa de respaldo**: Cada llamada abre un túnel temporal escuchando solo en `127.0.0.1` y lo cierra antes de responder. Una conexión con SSH **nunca** intenta conectarse directamente si falla el túnel.
- **Errores sin fugas**: Los errores SSH solo indican el número de salto (p. ej., `SSH hop 1: authentication failed`), sin exponer hosts, usuarios, contraseñas ni rutas de llaves.
- **Claves de host**: Sigue el comportamiento por defecto de DBeaver.

### 4. Enmascaramiento automático de datos sensibles (resultados SQL)

Activado por defecto (`DBEAVERMCP_MASKING_MODE=standard`), cada celda devuelta por `execute_read_only_query` pasa por un motor de enmascaramiento en dos capas antes de salir del proceso:

- **Capa A — Detección por nombre de columna** (soporta `snake_case`, `camelCase`, prefijos de tabla y nombres en español e inglés, respetando metadatos como `_at`, `_count`, `_verified`, `is_*`):
  - **Secretos y credenciales** (`contrasena`, `contraseña`, `clave`, `password`, `secret`, `api_key`, `access_token`, `private_key`, `cvv`, etc.) → `[REDACTED]`
  - **Teléfono / Móvil / Celular** (`telefono`, `movil`, `celular` — p. ej. `+34 612 345 678`) → `+346****5678`
  - **Correo electrónico** (`correo`, `email` — p. ej. `carlos.garcia@ejemplo.es`) → `c***@ejemplo.es`
  - **Documento de identidad** (`dni`, `nie`, `curp`, `rfc`, `cedula`, `rut`, `pasaporte` — p. ej. DNI `12345678Z` → `1****Z`, CURP `GARC850101HDFRRL09` → `GARC**********RL09`)
  - **Tarjeta / Cuenta bancaria / IBAN / CLABE** (`cuenta_bancaria`, `tarjeta`, `iban`, `clabe` — p. ej. `ES9121000418450200051332` → `ES91****************1332`)
  - **Nombre completo / Titular** (`nombre_completo`, `titular`, `destinatario` — p. ej. `Carlos García`) → `C*** G***`
  - **Dirección / Domicilio** (`direccion`, `domicilio` — p. ej. `Calle Gran Vía 28, 28013 Madrid`) → `Calle ****`
- **Capa B — Detección por patrón de valor y JSON recursivo** (detecta datos sensibles incluso en alias como `SELECT telefono AS col1` o dentro de columnas `JSON`/`JSONB`/`TEXT`):
  - Bloques de claves privadas PEM, tokens JWT, claves API/nube (`sk-`, `AKIA...`, `ghp_...`, `AIza...`, `Bearer ...`), URLs de bases de datos y pares `password=...`
  - Correos electrónicos y tarjetas bancarias verificadas mediante algoritmo **Luhn + prefijo BIN** (Visa, Mastercard, Amex, Discover, JCB, UnionPay), evitando falsos positivos en IDs numéricos de pedidos o Snowflake
  - Inspección recursiva de claves y valores tanto en columnas `JSON`/`JSONB` nativas como en cadenas JSON dentro de `TEXT`/`VARCHAR`
- **Modos y personalización**:
  - `standard` *(por defecto)*: todas las reglas anteriores
  - `strict`: además enmascara columnas `username`/`nickname`/`ip` y direcciones IPv4 en texto (`192.168.10.20` → `192.168.*.*`)
  - `off`: desactiva el enmascaramiento de resultados
  - Personalizable con `DBEAVERMCP_MASKING_EXTRA_COLUMNS`, `DBEAVERMCP_MASKING_ALLOW_COLUMNS` y `DBEAVERMCP_MASKING_EXTRA_REGEX`. Cuando se enmascaran celdas, la respuesta incluye `"maskedValues": <cantidad>`.

### 5. Qué no cubre esta herramienta

Ninguna protección en la capa de aplicación sustituye los permisos adecuados en la base de datos:

- **Usuarios de base de datos con permisos de escritura**: La garantía absoluta es conectarse con un usuario que tenga **solo `SELECT`** sobre las tablas permitidas.
- **Funciones definidas por el usuario (UDF) con efectos secundarios**: Una lista estática no puede identificar funciones personalizadas que escriban datos; no otorgues `EXECUTE` sobre ellas al usuario de solo lectura.
- **Datos de negocio específicos**: El enmascaramiento integrado cubre datos personales, financieros y secretos habituales; para campos sensibles propios de tu negocio, usa `DBEAVERMCP_MASKING_EXTRA_COLUMNS` o `DBEAVERMCP_MASKING_EXTRA_REGEX`.
- **Nombres visibles de conexión**: Si nombraste una conexión en DBeaver con el dominio real de tu servidor, cámbiale el nombre en DBeaver por un alias amigable (p. ej., `prod-postgres`).

---

## Inicio rápido

### Opción 1: Descargar binario precompilado (recomendado)

Descarga el archivo para tu plataforma desde la página de [Releases](https://github.com/yjgoo/dbeaver-mcp-rs/releases):

- macOS Apple Silicon (ARM64): `dbeaver-mcp-rs-<version>-macos-arm64.tar.gz`
- macOS Intel (x64): `dbeaver-mcp-rs-<version>-macos-x64.tar.gz`
- Linux x64: `dbeaver-mcp-rs-<version>-linux-x64.tar.gz`
- Windows x64: `dbeaver-mcp-rs-<version>-windows-x64.zip`

Cada versión incluye `SHA256SUMS.txt` para verificar su integridad. Descomprime el archivo y apunta tu herramienta de IA a `dbeaver-mcp-rs` (macOS/Linux) o `dbeaver-mcp-rs.exe` (Windows).

### Opción 2: Compilar desde el código fuente

#### Requisitos previos

- Toolchain de Rust (`edition = 2024`, verificado con Rust 1.93.0)
- Instalación local de DBeaver con conexiones guardadas

#### Compilación y pruebas

```bash
# Ejecuta todas las pruebas unitarias, de privacidad y de túneles SSH en proceso (usa workspaces temporales; nunca lee tu DBeaverData real)
cargo test

# Compila el binario nativo optimizado
cargo build --release
```

Binario generado:
- macOS / Linux: `target/release/dbeaver-mcp-rs`
- Windows: `target\release\dbeaver-mcp-rs.exe`

### Publicar una nueva versión (GitHub Actions)

GitHub Actions ejecuta las pruebas en Windows, Linux y macOS, compila los 4 paquetes, genera `SHA256SUMS.txt` y publica una Release automáticamente al subir una etiqueta semántica (`v*`):

```bash
git tag -a v0.2.0 -m "Release v0.2.0"
git push origin v0.2.0
```

También puedes lanzar el flujo **Release** manualmente desde la pestaña **Actions** (`workflow_dispatch`).

---

## Configuración en herramientas de IA

### Claude Code

```bash
# macOS / Linux
claude mcp add --scope user --transport stdio dbeaver-mcp -- /opt/dbeaver-mcp-rs/dbeaver-mcp-rs

# Windows (PowerShell)
claude mcp add --scope user --transport stdio dbeaver-mcp -- "C:\Tools\dbeaver-mcp-rs\dbeaver-mcp-rs.exe"
```

### Antigravity

Edita `~/.gemini/config/mcp_config.json`:

```json
{
  "mcpServers": {
    "dbeaver-mcp": {
      "command": "/opt/dbeaver-mcp-rs/dbeaver-mcp-rs"
    }
  }
}
```

Opcionalmente puedes limitar las conexiones visibles, ajustar el enmascaramiento o usar un workspace aislado con `env`:

```json
{
  "mcpServers": {
    "dbeaver-mcp": {
      "command": "/opt/dbeaver-mcp-rs/dbeaver-mcp-rs",
      "env": {
        "DBEAVERMCP_ALLOWED_CONNECTIONS": "facturacion-dev,analitica-ro",
        "DBEAVERMCP_QUERY_TIMEOUT_SECONDS": "15",
        "DBEAVERMCP_MASKING_MODE": "standard",
        "DBEAVERMCP_MASKING_EXTRA_COLUMNS": "salario,numero_seguro"
      }
    }
  }
}
```

*(En Windows utiliza rutas con barras invertidas escapadas, como `"C:\\Tools\\dbeaver-mcp-rs\\dbeaver-mcp-rs.exe"`.)*

### Cursor

Añade la misma entrada `mcpServers` en `~/.cursor/mcp.json`.

### Codex CLI

Añade en `~/.codex/config.toml`:

```toml
[mcp_servers.dbeaver-mcp]
command = "/opt/dbeaver-mcp-rs/dbeaver-mcp-rs"
```

---

## Herramientas MCP

### `list_available_connections`

No recibe argumentos. Lee el workspace de DBeaver dinámicamente en cada llamada (sin necesidad de reiniciar al añadir o editar conexiones) y devuelve únicamente metadatos seguros:

| Campo | Significado |
|---|---|
| `connectionName` | Identificador único para pasar a `execute_read_only_query` |
| `project` | Nombre del proyecto en DBeaver |
| `name` | Nombre visible de la conexión en DBeaver |
| `dbType` | `postgresql`, `mysql`, `oracle` o `unsupported` |
| `available` | Indica si la conexión está lista para consultarse |
| `unavailableReason` | Presente solo si no está disponible: `CREDENTIALS_NOT_SAVED`, `UNSUPPORTED_DATABASE`, `SSH_CREDENTIALS_NOT_SAVED`, `SSH_KEY_NOT_FOUND`, `SSH_AGENT_NOT_FOUND` o `INVALID_CONFIGURATION` |

### `execute_read_only_query`

| Parámetro | Obligatorio | Por defecto | Significado |
|---|---|---|---|
| `connectionName` | Sí | — | Un `connectionName` devuelto por `list_available_connections` |
| `statements` | Sí | — | Lista de sentencias SQL, **una sentencia por elemento**, ejecutadas en orden (máx. 50) |
| `timeoutInSeconds` | No | `30` | Tiempo límite total de la llamada en segundos, incluida la conexión (`1..=máximo configurado`) |
| `maxRows` | No | `200` | Filas máximas devueltas por sentencia (`1..=5000`) |

Devuelve JSON compacto con un resultado por sentencia (si una sentencia falla, las demás continúan ejecutándose). Cuando el enmascaramiento modifica celdas, `maskedValues` indica cuántas fueron protegidas:

```json
{
  "results": [
    {
      "columns": ["id", "nombre_completo", "telefono", "correo", "dni", "estado"],
      "rows": [
        [1, "C*** G***", "+346****5678", "c***@ejemplo.es", "1****Z", "ACTIVO"],
        [2, "L*** M***", "+525****5678", "l***@ejemplo.mx", "8****A", "PENDIENTE"]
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

## Configuración

Cada opción puede definirse mediante variable de entorno o parámetro CLI `--clave=valor` (los parámetros CLI tienen prioridad sobre las variables de entorno):

| Variable de entorno | Parámetro CLI | Por defecto | Significado |
|---|---|---|---|
| `DBEAVERMCP_DBEAVER_WORKSPACE_DIR` | `--dbeavermcp.dbeaver.workspace-dir` / `--workspace-dir` | `workspace6` estándar de DBeaver | Ruta del workspace de DBeaver (`~/Library/DBeaverData/workspace6` en macOS, `~/.local/share/DBeaverData/workspace6` en Linux, `%APPDATA%\DBeaverData\workspace6` en Windows) |
| `DBEAVERMCP_ALLOWED_CONNECTIONS` | `--allowed-connections` | *(sin definir = todas)* | Lista blanca separada por comas (`connectionName`, `name` o `project/name`) |
| `DBEAVERMCP_DENIED_CONNECTIONS` | `--denied-connections` | *(vacío)* | Lista negra separada por comas (tiene prioridad sobre la lista blanca) |
| `DBEAVERMCP_QUERY_DEFAULT_MAX_ROWS` | `--dbeavermcp.query.default-max-rows` | `200` | Valor por defecto de `maxRows` |
| `DBEAVERMCP_QUERY_MAX_ROWS_CEILING` | `--dbeavermcp.query.max-rows-ceiling` | `5000` | Límite máximo permitido para `maxRows` |
| `DBEAVERMCP_QUERY_TIMEOUT_SECONDS` | `--dbeavermcp.query.timeout-seconds` | `30` | Tiempo límite por defecto y máximo de la llamada (segundos) |
| `DBEAVERMCP_SSH_CONNECT_TIMEOUT_SECONDS` | `--dbeavermcp.ssh.connect-timeout-seconds` | `15` | Tiempo límite de conexión/autenticación por cada salto SSH (segundos) |
| `DBEAVERMCP_MASKING_MODE` | `--dbeavermcp.masking.mode` / `--masking-mode` | `standard` | Modo de enmascaramiento: `standard`, `strict` u `off` |
| `DBEAVERMCP_MASKING_EXTRA_COLUMNS` | `--dbeavermcp.masking.extra-columns` / `--masking-extra-columns` | *(vacío)* | Columnas o subcadenas adicionales (separadas por comas) redactadas como `[REDACTED]` |
| `DBEAVERMCP_MASKING_ALLOW_COLUMNS` | `--dbeavermcp.masking.allow-columns` / `--masking-allow-columns` | *(vacío)* | Nombres de columnas excluidos del enmascaramiento |
| `DBEAVERMCP_MASKING_EXTRA_REGEX` | `--dbeavermcp.masking.extra-regex` / `--masking-extra-regex` | *(vacío)* | Expresiones regulares personalizadas (separadas por `;;`) para redactar cadenas |
| `DBEAVERMCP_QUERY_MAX_STATEMENTS` | `--dbeavermcp.query.max-statements` | `50` | Máximo de sentencias por llamada |
| `DBEAVERMCP_QUERY_MAX_VALUE_LENGTH` | `--dbeavermcp.query.max-value-length` | `65536` | Máximo de caracteres (o bytes antes de Base64) por celda |

---

## Estructura del proyecto

```text
dbeaver-mcp-rs/
├── .github/workflows/
│   ├── ci.yml                # CI multiplataforma (Windows / Linux / macOS)
│   └── release.yml           # Publicación automática de Releases en 4 plataformas + SHA256SUMS.txt
├── Cargo.toml
├── README.md                 # Documentación en inglés
├── README.es.md              # Documentación en español
├── README.zh-CN.md           # Documentación en chino simplificado
├── src/
│   ├── main.rs               # Punto de entrada: carga configuración e inicia el servidor MCP stdio
│   ├── config.rs             # Variables de entorno, parámetros CLI, filtros y configuración de enmascaramiento
│   ├── masking.rs            # Motor de enmascaramiento de resultados (columnas + patrones + JSON)
│   ├── redact.rs             # Saneador de errores (URLs, contraseñas, hosts, IPs, rutas locales)
│   ├── dbeaver/
│   │   ├── crypto.rs         # Descifrado AES-128-CBC de credentials-config.json de DBeaver
│   │   ├── url.rs            # Parser de URLs JDBC para PostgreSQL/MySQL y modos SSL
│   │   └── workspace.rs      # Escáner multiproyecto, desambiguación y listados privados
│   ├── guard/
│   │   ├── lexical.rs        # Capa 1: análisis léxico (una sola sentencia y comentarios)
│   │   ├── syntax.rs         # Capa 2: visitante AST de solo lectura con sqlparser
│   │   └── dialects.rs       # Registro de funciones prohibidas para PostgreSQL y MySQL
│   ├── db/
│   │   ├── postgres.rs       # Ejecutor de solo lectura en Rust puro para PostgreSQL
│   │   ├── mysql.rs          # Ejecutor de solo lectura en Rust puro para MySQL (con respaldo en texto)
│   │   ├── oracle.rs         # Ejecutor de solo lectura en Rust puro para Oracle (Service Name / SID / TNS)
│   │   └── value.rs          # Truncado de cadenas/bytes y formato exacto de Decimal
│   ├── ssh/
│   │   └── mod.rs            # Túnel SSH simple y multisalto en Rust puro (127.0.0.1:0)
│   └── mcp/
│       └── mod.rs            # Transporte stdio JSON-RPC 2.0 MCP y manejadores de herramientas
└── tests/
    ├── mcp_privacy_e2e.rs    # Pruebas E2E de cero fugas y protocolo stdio del binario real
    └── ssh_tunnel_e2e.rs     # Pruebas E2E de túneles SSH de 1 y 2 saltos en proceso
```

---

## Créditos y licencia

- Inspirado en [FelipeFlohr/dbeaver-mcp](https://github.com/FelipeFlohr/dbeaver-mcp), [dbeaver-config](https://github.com/FelipeFlohr/dbeaver-config) y [dbpeek](https://github.com/FelipeFlohr/dbpeek).
- Distribuido bajo la [Licencia MIT](LICENSE).
