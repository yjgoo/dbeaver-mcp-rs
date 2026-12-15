use crate::dbeaver::workspace::DbType;
use crate::guard::{GuardLayer, GuardRejection};

const ALLOWED_FIRST_KEYWORDS: &[&str] = &[
    "SELECT",
    "WITH",
    "EXPLAIN",
    "SHOW",
    "VALUES",
    "DESCRIBE",
    "DESC",
];

pub struct LexicalResult {
    /// Original single-statement SQL (with at most one trailing `;` stripped) to execute on the DB.
    pub cleaned_sql: String,
    /// Canonical SQL for AST parsing (with Oracle `q'[...]'` literals normalized to standard `'...'`).
    pub parse_sql: String,
}

/// Layer 1: Lexical guard.
///
/// Enforces:
/// - No unterminated string literals, quoted identifiers, dollar-quotes, or block comments.
/// - No nested block comments or MySQL executable comments (`/*!...*/`).
/// - No `//` lexical ambiguity outside literals/comments.
/// - Single statement only (rejects `;` with code after it or multiple `;`; strips at most one trailing `;`).
/// - Statement must start with an allowed read-only keyword (`SELECT`, `WITH`, `EXPLAIN`, `SHOW`, `VALUES`, `DESCRIBE`, `DESC`).
pub fn check_and_strip_trailing_semicolon(
    sql: &str,
    db_type: DbType,
) -> Result<LexicalResult, GuardRejection> {
    let bytes = sql.as_bytes();
    let len = bytes.len();
    let mut i = 0;

    let mut first_keyword: Option<String> = None;
    let mut code_seen = false;
    let mut semicolon_pos: Option<usize> = None;
    let mut parse_sql = String::with_capacity(sql.len());

    while i < len {
        let b = bytes[i];

        // Whitespace
        if b.is_ascii_whitespace() {
            parse_sql.push(b as char);
            i += 1;
            continue;
        }

        // Line comment: `-- ...`
        if b == b'-' && i + 1 < len && bytes[i + 1] == b'-' {
            i += 2;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            parse_sql.push(' ');
            continue;
        }

        // MySQL `# ...` line comment
        if db_type == DbType::Mysql && b == b'#' {
            i += 1;
            while i < len && bytes[i] != b'\n' {
                i += 1;
            }
            parse_sql.push(' ');
            continue;
        }

        // Block comment: `/* ... */`
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'*' {
            // Reject MySQL executable / conditional comments `/*! ... */` or `/*+ ... */`?
            // Note: `/*!` executes arbitrary SQL in MySQL; strictly reject it!
            if i + 2 < len && bytes[i + 2] == b'!' {
                return Err(reject(
                    "MySQL executable comments (/*! ... */) are not allowed",
                ));
            }
            i += 2;
            let mut closed = false;
            while i + 1 < len {
                if bytes[i] == b'/' && bytes[i + 1] == b'*' {
                    return Err(reject("nested block comments are not allowed"));
                }
                if bytes[i] == b'*' && bytes[i + 1] == b'/' {
                    i += 2;
                    closed = true;
                    break;
                }
                i += 1;
            }
            if !closed {
                return Err(reject("statement contains an unterminated block comment"));
            }
            parse_sql.push(' ');
            continue;
        }

        // Reject `//` ambiguity outside strings/comments
        if b == b'/' && i + 1 < len && bytes[i + 1] == b'/' {
            return Err(reject("'//' outside strings or comments is not allowed"));
        }

        // If we already saw a semicolon, any subsequent non-whitespace/non-comment token means multiple statements!
        if semicolon_pos.is_some() {
            return Err(reject(
                "only one statement per query is allowed; found extra tokens after ';'",
            ));
        }

        // Semicolon
        if b == b';' {
            semicolon_pos = Some(i);
            i += 1;
            continue;
        }

        // Oracle alternative quoting syntax: `q'[...]'`, `q'<...>'`, `q'{...}'`, `q'(...)'`, `q'!...!'`
        if db_type == DbType::Oracle
            && matches!(b, b'q' | b'Q')
            && i + 2 < len
            && bytes[i + 1] == b'\''
            && (i == 0 || !is_word_byte(bytes[i - 1]))
        {
            code_seen = true;
            let closer = match bytes[i + 2] {
                b'[' => b']',
                b'<' => b'>',
                b'{' => b'}',
                b'(' => b')',
                other => other,
            };
            let close_seq = [closer, b'\''];
            let body_start = i + 3;
            let mut found = None;
            let mut j = body_start;
            while j + 1 < len {
                if bytes[j] == close_seq[0] && bytes[j + 1] == close_seq[1] {
                    found = Some((j, j + 2));
                    break;
                }
                j += 1;
            }
            let (body_end, next_i) = found.ok_or_else(|| {
                reject("statement contains an unterminated Oracle q-quoted string literal")
            })?;
            // Normalize into standard single-quoted string for AST parser
            let body = &sql[body_start..body_end];
            parse_sql.push('\'');
            parse_sql.push_str(&body.replace('\'', "''"));
            parse_sql.push('\'');
            i = next_i;
            continue;
        }

        // Single-quoted string literal `'...'`
        if b == b'\'' {
            let allow_backslash = db_type == DbType::Mysql
                || (i > 0
                    && matches!(bytes[i - 1], b'e' | b'E')
                    && (i < 2 || !is_word_byte(bytes[i - 2])));
            code_seen = true;
            let start = i;
            i = skip_quoted(bytes, i, b'\'', allow_backslash)
                .ok_or_else(|| reject("statement contains an unterminated string literal"))?;
            parse_sql.push_str(&sql[start..i]);
            continue;
        }

        // Quoted identifiers: `"..."`, `` `...` ``, or SQL Server/SQLite `[...]`
        if b == b'"' || b == b'`' {
            code_seen = true;
            let start = i;
            i = skip_quoted(bytes, i, b, false)
                .ok_or_else(|| reject("statement contains an unterminated quoted identifier"))?;
            parse_sql.push_str(&sql[start..i]);
            continue;
        }
        if matches!(db_type, DbType::SqlServer | DbType::Sqlite) && b == b'[' {
            code_seen = true;
            let start = i;
            i = skip_bracket_ident(bytes, i)
                .ok_or_else(|| reject("statement contains an unterminated bracketed identifier"))?;
            parse_sql.push_str(&sql[start..i]);
            continue;
        }

        // PostgreSQL dollar-quoted string `$tag$...$tag$`
        if db_type == DbType::Postgresql && b == b'$' {
            if let Some(tag_len) = dollar_tag_len(&sql[i..]) {
                if i > 0 && is_word_byte(bytes[i - 1]) {
                    return Err(reject(
                        "dollar-quoted string immediately after an identifier is ambiguous and not allowed",
                    ));
                }
                code_seen = true;
                let start = i;
                let tag = &sql[i..i + tag_len];
                let after_open = i + tag_len;
                let rel_close = sql[after_open..].find(tag).ok_or_else(|| {
                    reject("statement contains an unterminated dollar-quoted string")
                })?;
                i = after_open + rel_close + tag_len;
                parse_sql.push_str(&sql[start..i]);
                continue;
            }
        }

        // Allow leading opening parentheses before first keyword (e.g. `(SELECT 1) UNION (SELECT 2)`)
        if !code_seen && b == b'(' {
            parse_sql.push('(');
            i += 1;
            continue;
        }

        // Word / keyword
        if b.is_ascii_alphabetic() || b == b'_' {
            let start = i;
            while i < len && is_word_byte(bytes[i]) {
                i += 1;
            }
            if !code_seen {
                let kw = sql[start..i].to_ascii_uppercase();
                first_keyword = Some(kw);
                code_seen = true;
            }
            parse_sql.push_str(&sql[start..i]);
            continue;
        }

        // Any other code symbol / digit (preserve UTF-8 multibyte chars intact)
        code_seen = true;
        let ch = sql[i..].chars().next().unwrap();
        parse_sql.push(ch);
        i += ch.len_utf8();
    }

    if !code_seen {
        return Err(reject("statement is empty"));
    }

    let kw = first_keyword.ok_or_else(|| {
        reject("statement must start with a read-only keyword; found a literal, number, or symbol")
    })?;

    if !ALLOWED_FIRST_KEYWORDS.contains(&kw.as_str()) {
        return Err(reject(format!(
            "statement must start with one of [SELECT, WITH, EXPLAIN, SHOW, VALUES, DESCRIBE, DESC]; found '{kw}'"
        )));
    }

    let cleaned = match semicolon_pos {
        Some(pos) => sql[..pos].trim().to_string(),
        None => sql.trim().to_string(),
    };

    Ok(LexicalResult {
        cleaned_sql: cleaned,
        parse_sql: parse_sql.trim().to_string(),
    })
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn skip_quoted(bytes: &[u8], start: usize, quote: u8, allow_backslash: bool) -> Option<usize> {
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        let b = bytes[i];
        if allow_backslash && b == b'\\' {
            if i + 1 >= len {
                return None;
            }
            i += 2;
            continue;
        }
        if b == quote {
            // Doubled quote escape (`''`, `""`, ``` `` ```)
            if i + 1 < len && bytes[i + 1] == quote {
                i += 2;
                continue;
            }
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn skip_bracket_ident(bytes: &[u8], start: usize) -> Option<usize> {
    let len = bytes.len();
    let mut i = start + 1;
    while i < len {
        if bytes[i] == b']' {
            // Doubled `]]` escape in T-SQL bracketed identifiers
            if i + 1 < len && bytes[i + 1] == b']' {
                i += 2;
                continue;
            }
            return Some(i + 1);
        }
        i += 1;
    }
    None
}

fn dollar_tag_len(slice: &str) -> Option<usize> {
    let bytes = slice.as_bytes();
    if bytes.len() < 2 || bytes[0] != b'$' {
        return None;
    }
    if bytes[1] == b'$' {
        return Some(2);
    }
    if !(bytes[1].is_ascii_alphabetic() || bytes[1] == b'_') {
        return None;
    }
    let mut i = 2;
    while i < bytes.len() {
        if bytes[i] == b'$' {
            return Some(i + 1);
        }
        if !(bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
            return None;
        }
        i += 1;
    }
    None
}

fn reject(msg: impl Into<String>) -> GuardRejection {
    GuardRejection {
        layer: GuardLayer::Lexical,
        message: msg.into(),
    }
}
