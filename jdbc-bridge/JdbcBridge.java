import java.io.BufferedReader;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.io.Reader;
import java.math.BigDecimal;
import java.net.URL;
import java.net.URLClassLoader;
import java.nio.charset.StandardCharsets;
import java.sql.Array;
import java.sql.Blob;
import java.sql.Clob;
import java.sql.Connection;
import java.sql.Driver;
import java.sql.DriverManager;
import java.sql.ResultSet;
import java.sql.ResultSetMetaData;
import java.sql.SQLException;
import java.sql.SQLTimeoutException;
import java.sql.SQLXML;
import java.sql.Statement;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.ServiceLoader;

/**
 * Minimal, zero-dependency JDBC micro-worker embedded inside dbeaver-mcp-rs.
 *
 * Security & privacy model:
 * - Reads one JSON request from stdin (never CLI args or env vars).
 * - Loads driver JARs in an isolated URLClassLoader and invokes Driver.connect() directly.
 * - Enforces read-only mode, transaction rollback after every statement, row caps,
 *   query timeouts, and bounded LOB/string/binary truncation.
 * - Writes one JSON response to stdout; Rust performs final secret redaction and PII masking.
 */
public final class JdbcBridge {

    private static final class TruncCounter {
        int count = 0;
    }

    public static void main(String[] args) {
        PrintStream realOut = new PrintStream(System.out, true, StandardCharsets.UTF_8);
        // Redirect System.out during driver execution so chatty JDBC drivers cannot corrupt JSON output.
        System.setOut(System.err);

        Map<String, Object> response = new LinkedHashMap<>();
        try {
            String rawInput = readAllStdin();
            if (rawInput.trim().isEmpty()) {
                response.put("connectionError", makeError("OTHER", "Empty request on stdin"));
                response.put("results", Collections.emptyList());
                realOut.println(JsonWriter.stringify(response));
                return;
            }

            Object parsed = new JsonParser(rawInput).parseValue();
            if (!(parsed instanceof Map<?, ?>)) {
                response.put("connectionError", makeError("OTHER", "Invalid JSON request: expected object"));
                response.put("results", Collections.emptyList());
                realOut.println(JsonWriter.stringify(response));
                return;
            }

            @SuppressWarnings("unchecked")
            Map<String, Object> req = (Map<String, Object>) parsed;
            executeRequest(req, response);
        } catch (Throwable t) {
            response.put("connectionError", makeError("OTHER", safeMessage(t)));
            response.put("results", Collections.emptyList());
        }

        realOut.println(JsonWriter.stringify(response));
        realOut.flush();
    }

    private static void executeRequest(Map<String, Object> req, Map<String, Object> response) {
        String jdbcUrl = asString(req.get("jdbcUrl"), "");
        String username = asString(req.get("username"), "");
        String password = asString(req.get("password"), "");
        String driverClass = asString(req.get("driverClass"), "");
        String readOnlyTxSql = asString(req.get("readOnlyTransactionSql"), "");
        int maxRows = Math.max(1, asInt(req.get("maxRows"), 200));
        int maxValueLength = Math.max(1, asInt(req.get("maxValueLength"), 65536));
        int timeoutSeconds = Math.max(1, asInt(req.get("timeoutSeconds"), 30));

        List<String> driverJars = asStringList(req.get("driverJars"));
        List<String> statements = asStringList(req.get("statements"));
        Map<String, String> extraProps = asStringMap(req.get("properties"));

        if (jdbcUrl.isEmpty()) {
            response.put("connectionError", makeError("CONNECTION", "Missing JDBC URL"));
            response.put("results", Collections.emptyList());
            return;
        }
        if (driverJars.isEmpty()) {
            response.put("connectionError", makeError("CONNECTION", "No JDBC driver JAR files provided"));
            response.put("results", Collections.emptyList());
            return;
        }

        long deadlineNanos = System.nanoTime() + (long) timeoutSeconds * 1_000_000_000L;

        URLClassLoader loader = null;
        Connection conn = null;
        try {
            List<URL> urls = new ArrayList<>();
            for (String jarPath : driverJars) {
                File f = new File(jarPath);
                if (f.isFile()) {
                    urls.add(f.toURI().toURL());
                }
            }
            if (urls.isEmpty()) {
                response.put("connectionError", makeError("CONNECTION", "No readable JDBC driver JARs found"));
                response.put("results", Collections.emptyList());
                return;
            }

            loader = new URLClassLoader(urls.toArray(new URL[0]), JdbcBridge.class.getClassLoader());
            Thread.currentThread().setContextClassLoader(loader);

            Driver driver = resolveDriver(loader, driverClass, jdbcUrl);
            if (driver == null) {
                response.put("connectionError", makeError("CONNECTION", "Unable to locate a matching JDBC Driver in provided JARs"));
                response.put("results", Collections.emptyList());
                return;
            }

            Properties props = new Properties();
            for (Map.Entry<String, String> e : extraProps.entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    props.setProperty(e.getKey(), e.getValue());
                }
            }
            if (!username.isEmpty()) {
                props.setProperty("user", username);
            }
            if (!password.isEmpty()) {
                props.setProperty("password", password);
            }

            try {
                DriverManager.setLoginTimeout(timeoutSeconds);
            } catch (Throwable ignored) {
            }

            conn = driver.connect(jdbcUrl, props);
            if (conn == null) {
                response.put("connectionError", makeError("CONNECTION", "JDBC driver declined connection URL"));
                response.put("results", Collections.emptyList());
                return;
            }

            // Layer 3a: Request read-only mode on JDBC connection (best-effort for drivers that support it)
            try {
                conn.setReadOnly(true);
            } catch (Throwable ignored) {
            }

            // Layer 3b: Disable auto-commit so every statement runs inside an explicit transaction rolled back in Layer 4
            boolean transactional = false;
            try {
                conn.setAutoCommit(false);
                transactional = !conn.getAutoCommit();
            } catch (Throwable ignored) {
                transactional = false;
            }

            List<Map<String, Object>> results = new ArrayList<>(statements.size());
            for (String sql : statements) {
                long remainingMs = (deadlineNanos - System.nanoTime()) / 1_000_000L;
                if (remainingMs <= 0) {
                    results.add(makeStatementError("TIMEOUT", "Not run: call time limit reached"));
                    continue;
                }
                int remSecs = (int) Math.max(1L, Math.min(Integer.MAX_VALUE, (remainingMs + 999L) / 1000L));
                results.add(runOneStatement(
                        conn,
                        sql,
                        readOnlyTxSql,
                        transactional,
                        maxRows,
                        maxValueLength,
                        remSecs
                ));
            }

            response.put("connectionError", null);
            response.put("results", results);
        } catch (Throwable t) {
            String kind = classifyError(t, true);
            response.put("connectionError", makeError(kind, safeMessage(t)));
            response.put("results", Collections.emptyList());
        } finally {
            if (conn != null) {
                try {
                    if (!conn.getAutoCommit()) {
                        conn.rollback();
                    }
                } catch (Throwable ignored) {
                }
                try {
                    conn.close();
                } catch (Throwable ignored) {
                }
            }
            if (loader != null) {
                try {
                    loader.close();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static Driver resolveDriver(URLClassLoader loader, String driverClass, String jdbcUrl) throws Exception {
        if (driverClass != null && !driverClass.trim().isEmpty()) {
            Class<?> cls = Class.forName(driverClass.trim(), true, loader);
            Object instance = cls.getDeclaredConstructor().newInstance();
            if (instance instanceof Driver) {
                return (Driver) instance;
            }
            throw new IllegalStateException("Configured class does not implement java.sql.Driver");
        }

        Driver fallback = null;
        ServiceLoader<Driver> sl = ServiceLoader.load(Driver.class, loader);
        for (Driver d : sl) {
            if (fallback == null) {
                fallback = d;
            }
            try {
                if (d.acceptsURL(jdbcUrl)) {
                    return d;
                }
            } catch (Throwable ignored) {
            }
        }
        return fallback;
    }

    private static Map<String, Object> runOneStatement(
            Connection conn,
            String sql,
            String readOnlyTxSql,
            boolean transactional,
            int maxRows,
            int maxValueLength,
            int timeoutSeconds
    ) {
        Statement stmt = null;
        ResultSet rs = null;
        try {
            if (readOnlyTxSql != null && !readOnlyTxSql.trim().isEmpty()) {
                try (Statement roStmt = conn.createStatement()) {
                    try {
                        roStmt.setQueryTimeout(timeoutSeconds);
                    } catch (Throwable ignored) {
                    }
                    roStmt.execute(readOnlyTxSql.trim());
                }
            }

            stmt = conn.createStatement();
            try {
                stmt.setQueryTimeout(timeoutSeconds);
            } catch (Throwable ignored) {
            }
            try {
                if (maxRows < Integer.MAX_VALUE) {
                    stmt.setMaxRows(maxRows + 1);
                }
            } catch (Throwable ignored) {
            }
            try {
                stmt.setFetchSize(Math.min(maxRows + 1, 200));
            } catch (Throwable ignored) {
            }

            boolean hasResultSet = stmt.execute(sql);
            List<String> columns = new ArrayList<>();
            List<List<Object>> rows = new ArrayList<>();
            boolean truncated = false;
            TruncCounter truncCounter = new TruncCounter();

            if (hasResultSet) {
                rs = stmt.getResultSet();
                if (rs != null) {
                    ResultSetMetaData meta = rs.getMetaData();
                    int colCount = meta.getColumnCount();
                    for (int i = 1; i <= colCount; i++) {
                        String label = meta.getColumnLabel(i);
                        if (label == null || label.isEmpty()) {
                            label = meta.getColumnName(i);
                        }
                        columns.add(label != null ? label : ("col_" + i));
                    }

                    while (rs.next()) {
                        if (rows.size() >= maxRows) {
                            truncated = true;
                            break;
                        }
                        List<Object> row = new ArrayList<>(colCount);
                        for (int i = 1; i <= colCount; i++) {
                            Object val = readColumnValue(rs, i, maxValueLength, truncCounter);
                            row.add(val);
                        }
                        rows.add(row);
                    }
                }
            }

            Map<String, Object> ok = new LinkedHashMap<>();
            ok.put("ok", Boolean.TRUE);
            ok.put("columns", columns);
            ok.put("rows", rows);
            ok.put("truncated", Boolean.valueOf(truncated));
            ok.put("truncatedValues", Integer.valueOf(truncCounter.count));
            return ok;
        } catch (Throwable t) {
            return makeStatementError(classifyError(t, false), safeMessage(t));
        } finally {
            if (rs != null) {
                try {
                    rs.close();
                } catch (Throwable ignored) {
                }
            }
            if (stmt != null) {
                try {
                    stmt.close();
                } catch (Throwable ignored) {
                }
            }
            // Layer 4: unconditionally rollback after every statement.
            if (transactional) {
                try {
                    conn.rollback();
                } catch (Throwable ignored) {
                }
            }
        }
    }

    private static Object readColumnValue(
            ResultSet rs,
            int colIdx,
            int maxLen,
            TruncCounter truncCounter
    ) throws SQLException {
        Object obj = rs.getObject(colIdx);
        if (obj == null || rs.wasNull()) {
            return null;
        }
        return convertValue(obj, maxLen, truncCounter);
    }

    private static Object convertValue(Object obj, int maxLen, TruncCounter truncCounter) {
        if (obj == null) {
            return null;
        }
        if (obj instanceof Boolean) {
            return obj;
        }
        if (obj instanceof Byte || obj instanceof Short || obj instanceof Integer || obj instanceof Long) {
            return ((Number) obj).longValue();
        }
        if (obj instanceof Float) {
            float f = (Float) obj;
            return Float.isFinite(f) ? Double.valueOf(f) : Float.toString(f);
        }
        if (obj instanceof Double) {
            double d = (Double) obj;
            return Double.isFinite(d) ? Double.valueOf(d) : Double.toString(d);
        }
        if (obj instanceof BigDecimal) {
            return convertBigDecimal((BigDecimal) obj);
        }
        if (obj instanceof String) {
            return truncateString((String) obj, maxLen, truncCounter);
        }
        if (obj instanceof byte[]) {
            return encodeBytes((byte[]) obj, maxLen, truncCounter);
        }
        if (obj instanceof Blob) {
            return readBlob((Blob) obj, maxLen, truncCounter);
        }
        if (obj instanceof Clob) {
            return readClob((Clob) obj, maxLen, truncCounter);
        }
        if (obj instanceof SQLXML) {
            try {
                String xml = ((SQLXML) obj).getString();
                return xml == null ? null : truncateString(xml, maxLen, truncCounter);
            } catch (Throwable ignored) {
                return "[UNREADABLE XML]";
            }
        }
        if (obj instanceof java.sql.Timestamp) {
            return ((java.sql.Timestamp) obj).toInstant().atOffset(ZoneOffset.UTC).toString();
        }
        if (obj instanceof java.sql.Date) {
            return obj.toString();
        }
        if (obj instanceof java.sql.Time) {
            return obj.toString();
        }
        if (obj instanceof OffsetDateTime) {
            return obj.toString();
        }
        if (obj instanceof Array) {
            try {
                Object arr = ((Array) obj).getArray();
                if (arr instanceof Object[]) {
                    Object[] items = (Object[]) arr;
                    List<Object> list = new ArrayList<>(items.length);
                    for (Object item : items) {
                        list.add(convertValue(item, maxLen, truncCounter));
                    }
                    String serialized = JsonWriter.stringify(list);
                    if (serialized.codePointCount(0, serialized.length()) <= maxLen) {
                        return list;
                    }
                    return truncateString(serialized, maxLen, truncCounter);
                }
            } catch (Throwable ignored) {
            }
        }
        return truncateString(String.valueOf(obj), maxLen, truncCounter);
    }

    private static Object convertBigDecimal(BigDecimal bd) {
        BigDecimal norm = bd.stripTrailingZeros();
        if (norm.scale() <= 0) {
            try {
                return norm.longValueExact();
            } catch (ArithmeticException ignored) {
            }
        }
        String s = norm.toPlainString();
        if (s.length() <= 15) {
            try {
                double d = Double.parseDouble(s);
                if (Double.isFinite(d) && Double.toString(d).equals(s)) {
                    return Double.valueOf(d);
                }
            } catch (NumberFormatException ignored) {
            }
        }
        return s;
    }

    private static String truncateString(String s, int maxLen, TruncCounter truncCounter) {
        if (s == null) {
            return null;
        }
        int cpCount = s.codePointCount(0, s.length());
        if (cpCount <= maxLen) {
            return s;
        }
        truncCounter.count++;
        int endIdx = s.offsetByCodePoints(0, maxLen);
        return s.substring(0, endIdx);
    }

    private static String encodeBytes(byte[] bytes, int maxLen, TruncCounter truncCounter) {
        if (bytes.length > maxLen) {
            truncCounter.count++;
            byte[] slice = new byte[maxLen];
            System.arraycopy(bytes, 0, slice, 0, maxLen);
            return Base64.getEncoder().encodeToString(slice);
        }
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static Object readBlob(Blob blob, int maxLen, TruncCounter truncCounter) {
        try (InputStream in = blob.getBinaryStream()) {
            if (in == null) {
                return null;
            }
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[8192];
            int limit = maxLen + 1;
            int total = 0;
            while (total < limit) {
                int toRead = Math.min(buf.length, limit - total);
                int n = in.read(buf, 0, toRead);
                if (n < 0) {
                    break;
                }
                baos.write(buf, 0, n);
                total += n;
            }
            return encodeBytes(baos.toByteArray(), maxLen, truncCounter);
        } catch (Throwable ignored) {
            return "[UNREADABLE BLOB]";
        }
    }

    private static Object readClob(Clob clob, int maxLen, TruncCounter truncCounter) {
        try (Reader reader = clob.getCharacterStream()) {
            if (reader == null) {
                return null;
            }
            StringBuilder sb = new StringBuilder();
            char[] buf = new char[4096];
            int cpCount = 0;
            while (cpCount <= maxLen) {
                int n = reader.read(buf);
                if (n < 0) {
                    break;
                }
                sb.append(buf, 0, n);
                cpCount = sb.codePointCount(0, sb.length());
            }
            return truncateString(sb.toString(), maxLen, truncCounter);
        } catch (Throwable ignored) {
            return "[UNREADABLE CLOB]";
        }
    }

    private static String classifyError(Throwable t, boolean duringConnect) {
        if (t instanceof SQLTimeoutException) {
            return "TIMEOUT";
        }
        if (t instanceof SQLException) {
            String state = ((SQLException) t).getSQLState();
            if (state != null) {
                String upper = state.toUpperCase(Locale.ROOT);
                if (upper.startsWith("08")) {
                    return "CONNECTION";
                }
                if (upper.startsWith("28") || upper.equals("42501")) {
                    return "PERMISSION";
                }
                if (upper.equals("42S02") || upper.equals("42S22")
                        || upper.equals("42P01") || upper.equals("42703")) {
                    return "UNKNOWN_IDENTIFIER";
                }
                if (upper.equals("57014") || upper.equals("HYT00") || upper.equals("HYT01")) {
                    return "TIMEOUT";
                }
            }
        }
        String msg = safeMessage(t).toLowerCase(Locale.ROOT);
        if (msg.contains("timed out") || msg.contains("timeout") || msg.contains("cancelled")) {
            return "TIMEOUT";
        }
        if (msg.contains("permission denied") || msg.contains("access denied")
                || msg.contains("not authorized") || msg.contains("insufficient privileges")
                || msg.contains("read-only") || msg.contains("readonly")) {
            return "PERMISSION";
        }
        if (msg.contains("does not exist") || msg.contains("unknown table")
                || msg.contains("unknown column") || msg.contains("table not found")
                || msg.contains("invalid object name")) {
            return "UNKNOWN_IDENTIFIER";
        }
        if (duringConnect || msg.contains("connection refused") || msg.contains("communications link failure")) {
            return "CONNECTION";
        }
        return "OTHER";
    }

    private static Map<String, Object> makeError(String kind, String message) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("kind", kind);
        m.put("message", message);
        return m;
    }

    private static Map<String, Object> makeStatementError(String kind, String message) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", Boolean.FALSE);
        m.put("kind", kind);
        m.put("message", message);
        return m;
    }

    private static String safeMessage(Throwable t) {
        String msg = t.getMessage();
        if (msg == null || msg.trim().isEmpty()) {
            return t.getClass().getSimpleName();
        }
        return msg.trim();
    }

    private static String readAllStdin() throws Exception {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8))) {
            char[] buf = new char[4096];
            int n;
            while ((n = br.read(buf)) >= 0) {
                sb.append(buf, 0, n);
            }
        }
        return sb.toString();
    }

    private static String asString(Object v, String def) {
        return v instanceof String ? (String) v : def;
    }

    private static int asInt(Object v, int def) {
        if (v instanceof Number) {
            return ((Number) v).intValue();
        }
        return def;
    }

    private static List<String> asStringList(Object v) {
        List<String> out = new ArrayList<>();
        if (v instanceof List<?>) {
            for (Object item : (List<?>) v) {
                if (item instanceof String) {
                    out.add((String) item);
                }
            }
        }
        return out;
    }

    private static Map<String, String> asStringMap(Object v) {
        Map<String, String> out = new LinkedHashMap<>();
        if (v instanceof Map<?, ?>) {
            for (Map.Entry<?, ?> e : ((Map<?, ?>) v).entrySet()) {
                if (e.getKey() != null && e.getValue() != null) {
                    out.put(String.valueOf(e.getKey()), String.valueOf(e.getValue()));
                }
            }
        }
        return out;
    }

    // --- Minimal zero-dependency RFC 8259 JSON parser ---

    private static final class JsonParser {
        private final String s;
        private int pos;

        JsonParser(String s) {
            this.s = s;
            this.pos = 0;
        }

        Object parseValue() {
            skipWs();
            if (pos >= s.length()) {
                throw new IllegalArgumentException("Unexpected end of JSON");
            }
            char c = s.charAt(pos);
            switch (c) {
                case '{':
                    return parseObject();
                case '[':
                    return parseArray();
                case '"':
                    return parseString();
                case 't':
                    expectLiteral("true");
                    return Boolean.TRUE;
                case 'f':
                    expectLiteral("false");
                    return Boolean.FALSE;
                case 'n':
                    expectLiteral("null");
                    return null;
                default:
                    if (c == '-' || (c >= '0' && c <= '9')) {
                        return parseNumber();
                    }
                    throw new IllegalArgumentException("Unexpected character in JSON at " + pos);
            }
        }

        private Map<String, Object> parseObject() {
            pos++; // '{'
            Map<String, Object> map = new LinkedHashMap<>();
            skipWs();
            if (peek('}')) {
                pos++;
                return map;
            }
            while (true) {
                skipWs();
                String key = parseString();
                skipWs();
                expectChar(':');
                Object val = parseValue();
                map.put(key, val);
                skipWs();
                if (peek(',')) {
                    pos++;
                    continue;
                }
                if (peek('}')) {
                    pos++;
                    return map;
                }
                throw new IllegalArgumentException("Expected ',' or '}' at " + pos);
            }
        }

        private List<Object> parseArray() {
            pos++; // '['
            List<Object> list = new ArrayList<>();
            skipWs();
            if (peek(']')) {
                pos++;
                return list;
            }
            while (true) {
                list.add(parseValue());
                skipWs();
                if (peek(',')) {
                    pos++;
                    continue;
                }
                if (peek(']')) {
                    pos++;
                    return list;
                }
                throw new IllegalArgumentException("Expected ',' or ']' at " + pos);
            }
        }

        private String parseString() {
            expectChar('"');
            StringBuilder sb = new StringBuilder();
            while (pos < s.length()) {
                char c = s.charAt(pos++);
                if (c == '"') {
                    return sb.toString();
                }
                if (c == '\\') {
                    if (pos >= s.length()) {
                        throw new IllegalArgumentException("Unterminated escape in JSON string");
                    }
                    char esc = s.charAt(pos++);
                    switch (esc) {
                        case '"':
                            sb.append('"');
                            break;
                        case '\\':
                            sb.append('\\');
                            break;
                        case '/':
                            sb.append('/');
                            break;
                        case 'b':
                            sb.append('\b');
                            break;
                        case 'f':
                            sb.append('\f');
                            break;
                        case 'n':
                            sb.append('\n');
                            break;
                        case 'r':
                            sb.append('\r');
                            break;
                        case 't':
                            sb.append('\t');
                            break;
                        case 'u':
                            if (pos + 4 > s.length()) {
                                throw new IllegalArgumentException("Invalid \\u escape");
                            }
                            int code = Integer.parseInt(s.substring(pos, pos + 4), 16);
                            sb.append((char) code);
                            pos += 4;
                            break;
                        default:
                            throw new IllegalArgumentException("Invalid JSON escape: \\" + esc);
                    }
                } else {
                    sb.append(c);
                }
            }
            throw new IllegalArgumentException("Unterminated JSON string");
        }

        private Number parseNumber() {
            int start = pos;
            if (peek('-')) {
                pos++;
            }
            while (pos < s.length() && Character.isDigit(s.charAt(pos))) {
                pos++;
            }
            boolean isFloat = false;
            if (peek('.')) {
                isFloat = true;
                pos++;
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) {
                    pos++;
                }
            }
            if (peek('e') || peek('E')) {
                isFloat = true;
                pos++;
                if (peek('+') || peek('-')) {
                    pos++;
                }
                while (pos < s.length() && Character.isDigit(s.charAt(pos))) {
                    pos++;
                }
            }
            String token = s.substring(start, pos);
            if (isFloat) {
                return Double.valueOf(Double.parseDouble(token));
            }
            return Long.valueOf(Long.parseLong(token));
        }

        private void expectLiteral(String lit) {
            if (!s.startsWith(lit, pos)) {
                throw new IllegalArgumentException("Expected " + lit + " at " + pos);
            }
            pos += lit.length();
        }

        private void expectChar(char expected) {
            if (pos >= s.length() || s.charAt(pos) != expected) {
                throw new IllegalArgumentException("Expected '" + expected + "' at " + pos);
            }
            pos++;
        }

        private boolean peek(char c) {
            return pos < s.length() && s.charAt(pos) == c;
        }

        private void skipWs() {
            while (pos < s.length()) {
                char c = s.charAt(pos);
                if (c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                    pos++;
                } else {
                    break;
                }
            }
        }
    }

    // --- Minimal zero-dependency RFC 8259 JSON serializer ---

    private static final class JsonWriter {
        static String stringify(Object value) {
            StringBuilder sb = new StringBuilder();
            write(sb, value);
            return sb.toString();
        }

        private static void write(StringBuilder sb, Object value) {
            if (value == null) {
                sb.append("null");
            } else if (value instanceof Boolean) {
                sb.append(((Boolean) value) ? "true" : "false");
            } else if (value instanceof Long || value instanceof Integer) {
                sb.append(value);
            } else if (value instanceof Double) {
                double d = (Double) value;
                if (Double.isFinite(d)) {
                    sb.append(d);
                } else {
                    writeString(sb, Double.toString(d));
                }
            } else if (value instanceof String) {
                writeString(sb, (String) value);
            } else if (value instanceof List<?>) {
                sb.append('[');
                List<?> list = (List<?>) value;
                for (int i = 0; i < list.size(); i++) {
                    if (i > 0) {
                        sb.append(',');
                    }
                    write(sb, list.get(i));
                }
                sb.append(']');
            } else if (value instanceof Map<?, ?>) {
                sb.append('{');
                boolean first = true;
                for (Map.Entry<?, ?> entry : ((Map<?, ?>) value).entrySet()) {
                    if (!first) {
                        sb.append(',');
                    }
                    first = false;
                    writeString(sb, String.valueOf(entry.getKey()));
                    sb.append(':');
                    write(sb, entry.getValue());
                }
                sb.append('}');
            } else {
                writeString(sb, String.valueOf(value));
            }
        }

        private static void writeString(StringBuilder sb, String s) {
            sb.append('"');
            for (int i = 0; i < s.length(); i++) {
                char c = s.charAt(i);
                switch (c) {
                    case '"':
                        sb.append("\\\"");
                        break;
                    case '\\':
                        sb.append("\\\\");
                        break;
                    case '\b':
                        sb.append("\\b");
                        break;
                    case '\f':
                        sb.append("\\f");
                        break;
                    case '\n':
                        sb.append("\\n");
                        break;
                    case '\r':
                        sb.append("\\r");
                        break;
                    case '\t':
                        sb.append("\\t");
                        break;
                    default:
                        if (c < 0x20) {
                            sb.append(String.format(Locale.ROOT, "\\u%04x", (int) c));
                        } else {
                            sb.append(c);
                        }
                        break;
                }
            }
            sb.append('"');
        }
    }
}
