use std::borrow::Cow;
use std::sync::OnceLock;

use regex::{Captures, Regex};
use serde_json::{Map, Value};

use crate::config::{MaskingConfig, MaskingMode};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ColumnKind {
    Secret,
    Phone,
    Email,
    IdCard,
    BankCard,
    PersonalName,
    Address,
    Ip,
}

/// Masks sensitive PII, financial identifiers, and secrets in query result rows
/// before any data leaves the MCP server toward the LLM.
#[derive(Debug, Clone)]
pub struct DataMasker {
    config: MaskingConfig,
    extra_regexes: Vec<Regex>,
}

impl DataMasker {
    pub fn new(config: MaskingConfig) -> Self {
        let extra_regexes = config
            .extra_regexes
            .iter()
            .filter_map(|pat| Regex::new(pat).ok())
            .collect();
        Self {
            config,
            extra_regexes,
        }
    }

    pub fn is_enabled(&self) -> bool {
        self.config.mode != MaskingMode::Off
    }

    /// Mask all rows in place given the column names; returns the count of cells modified.
    pub fn mask_rows(&self, columns: &[String], rows: &mut [Vec<Value>]) -> usize {
        if !self.is_enabled() {
            return 0;
        }

        let col_kinds: Vec<Option<ColumnKind>> = columns
            .iter()
            .map(|c| self.classify_column(c))
            .collect();

        let mut masked_cells = 0usize;
        for row in rows.iter_mut() {
            for (idx, cell) in row.iter_mut().enumerate() {
                let col_name = columns.get(idx).map(String::as_str);
                if col_name.is_some_and(|n| self.is_allowed_column(n)) {
                    continue;
                }
                let kind = col_kinds.get(idx).copied().flatten();
                if self.mask_cell_in_place(cell, kind) {
                    masked_cells += 1;
                }
            }
        }
        masked_cells
    }

    fn is_allowed_column(&self, col: &str) -> bool {
        if self.config.allow_columns.is_empty() {
            return false;
        }
        let norm = normalize_column_name(col);
        self.config.allow_columns.contains(&norm)
            || self
                .config
                .allow_columns
                .contains(&col.trim().to_ascii_lowercase())
    }

    fn classify_column(&self, raw_col: &str) -> Option<ColumnKind> {
        if self.is_allowed_column(raw_col) {
            return None;
        }

        let norm = normalize_column_name(raw_col);
        if norm.is_empty() {
            return None;
        }

        // User-defined extra columns always get full redaction.
        if self
            .config
            .extra_columns
            .iter()
            .any(|pat| norm == *pat || norm.contains(pat.as_str()))
        {
            return Some(ColumnKind::Secret);
        }

        // Avoid masking pure metadata / boolean / timestamp / count columns.
        if is_metadata_column(&norm) {
            return None;
        }

        // 1. Hard secrets & credentials
        if matches_any_token(
            &norm,
            &[
                "password",
                "passwd",
                "pwd",
                "pass_hash",
                "password_hash",
                "passphrase",
                "salt",
                "secret",
                "api_key",
                "apikey",
                "access_key",
                "secret_key",
                "private_key",
                "client_secret",
                "app_secret",
                "webhook_secret",
                "encryption_key",
                "signing_key",
                "access_token",
                "refresh_token",
                "auth_token",
                "id_token",
                "session_token",
                "bearer_token",
                "oauth_token",
                "jwt",
                "cvv",
                "cvc",
                "pin_code",
                "contrasena",
                "contraseña",
                "clave",
                "llave_privada",
                "비밀번호",
                "암호",
                "비밀키",
                "시크릿",
                "토큰",
                "пароль",
                "секрет",
                "токен",
                "приватный_ключ",
                "パスワード",
                "暗証番号",
                "秘密鍵",
                "シークレット",
                "トークン",
                "密码",
                "密钥",
                "秘钥",
                "私钥",
                "口令",
                "令牌",
            ],
        ) || norm == "token"
            || norm.ends_with("_token")
            || norm.ends_with("_secret")
            || norm.ends_with("_key")
                && (norm.contains("api")
                    || norm.contains("access")
                    || norm.contains("secret")
                    || norm.contains("private")
                    || norm.contains("auth")
                    || norm.contains("encrypt")
                    || norm.contains("sign"))
        {
            return Some(ColumnKind::Secret);
        }

        // 2. National ID / ID Card / SSN / Passport
        if matches_any_token(
            &norm,
            &[
                "id_card",
                "idcard",
                "id_no",
                "id_number",
                "identity_no",
                "identity_card",
                "identity_number",
                "cert_no",
                "cert_num",
                "certificate_no",
                "national_id",
                "citizen_id",
                "ssn",
                "social_security",
                "passport",
                "pasaporte",
                "driver_license",
                "curp",
                "cedula",
                "cédula",
                "num_documento",
                "numero_documento",
                "주민등록번호",
                "주민번호",
                "여권",
                "паспорт",
                "снилс",
                "snils",
                "マイナンバー",
                "my_number",
                "mynumber",
                "個人番号",
                "パスポート",
                "旅券",
                "身份证",
                "证件号",
                "护照",
            ],
        ) || matches!(
            norm.as_str(),
            "dni" | "nie" | "nif" | "rfc" | "rut" | "cuit" | "rrn" | "инн" | "inn"
        ) {
            return Some(ColumnKind::IdCard);
        }

        // 3. Bank card / payment account / IBAN
        if matches_any_token(
            &norm,
            &[
                "bank_card",
                "bankcard",
                "card_no",
                "card_number",
                "credit_card",
                "debit_card",
                "bank_account",
                "bank_acct",
                "bank_no",
                "acct_no",
                "account_no",
                "iban",
                "tarjeta",
                "num_tarjeta",
                "numero_tarjeta",
                "cuenta_bancaria",
                "clabe",
                "계좌번호",
                "계좌",
                "카드번호",
                "номер_карты",
                "банковская_карта",
                "расчетный_счет",
                "расчётный_счёт",
                "карта",
                "口座番号",
                "銀行口座",
                "クレジットカード",
                "カード番号",
                "银行卡",
                "卡号",
                "银行账号",
            ],
        ) || matches!(norm.as_str(), "pan" | "счет" | "счёт")
        {
            return Some(ColumnKind::BankCard);
        }

        // 4. Phone / Mobile
        if matches_any_token(
            &norm,
            &[
                "phone",
                "mobile",
                "cellphone",
                "telephone",
                "tel_no",
                "tel_num",
                "contact_tel",
                "telefono",
                "teléfono",
                "movil",
                "móvil",
                "celular",
                "전화번호",
                "휴대폰",
                "휴대전화",
                "연락처",
                "전화",
                "телефон",
                "мобильный",
                "сотовый",
                "電話番号",
                "携帯電話",
                "携帯番号",
                "電話",
                "携帯",
                "手机",
                "电话",
                "联系方式",
            ],
        ) || norm == "tel"
        {
            return Some(ColumnKind::Phone);
        }

        // 5. Email
        if matches_any_token(
            &norm,
            &[
                "email",
                "e_mail",
                "correo",
                "이메일",
                "메일",
                "почта",
                "эл_почта",
                "メール",
                "メールアドレス",
                "邮箱",
                "邮件地址",
            ],
        ) || norm == "mail"
        {
            return Some(ColumnKind::Email);
        }

        // 6. Explicit personal / real name
        if matches_any_token(
            &norm,
            &[
                "real_name",
                "realname",
                "true_name",
                "full_name",
                "fullname",
                "card_holder",
                "holder_name",
                "legal_name",
                "contact_name",
                "receiver_name",
                "recipient_name",
                "person_name",
                "customer_name",
                "nombre_completo",
                "nombre_real",
                "titular",
                "destinatario",
                "성명",
                "실명",
                "수령인",
                "예금주",
                "фио",
                "полное_имя",
                "фамилия",
                "получатель",
                "владелец",
                "氏名",
                "本名",
                "お名前",
                "受取人",
                "口座名義",
                "名義人",
                "姓名",
                "真实姓名",
                "收件人",
                "持卡人",
                "法人",
            ],
        ) || norm == "이름" {
            return Some(ColumnKind::PersonalName);
        }

        // 7. Physical / shipping address
        if matches_any_token(
            &norm,
            &[
                "address",
                "home_addr",
                "detail_addr",
                "shipping_addr",
                "delivery_addr",
                "street_addr",
                "direccion",
                "dirección",
                "domicilio",
                "주소",
                "배송지",
                "адрес",
                "прописка",
                "住所",
                "所在地",
                "配送先",
                "住址",
                "地址",
            ],
        ) || norm == "addr"
        {
            return Some(ColumnKind::Address);
        }

        // 8. Strict-mode extras (generic name/username/IP columns)
        if self.config.mode == MaskingMode::Strict {
            if matches!(
                norm.as_str(),
                "username" | "user_name" | "nickname" | "nick_name" | "login_name"
            ) {
                return Some(ColumnKind::PersonalName);
            }
            if matches!(
                norm.as_str(),
                "ip" | "ip_addr" | "ip_address" | "client_ip" | "remote_ip" | "login_ip"
            ) {
                return Some(ColumnKind::Ip);
            }
        }

        None
    }

    fn mask_cell_in_place(&self, value: &mut Value, col_kind: Option<ColumnKind>) -> bool {
        match value {
            Value::Null => false,
            Value::Bool(_) => {
                // Only redact booleans if explicitly marked Secret via extra_columns? No, booleans aren't PII;
                // keep bools unless Secret column.
                if col_kind == Some(ColumnKind::Secret) {
                    *value = Value::String("[REDACTED]".to_string());
                    return true;
                }
                false
            }
            Value::Number(num) => {
                if let Some(kind) = col_kind {
                    let s = num.to_string();
                    let masked = mask_by_column_kind(&s, kind);
                    *value = Value::String(masked);
                    return true;
                }
                // Check raw numeric values for unquoted phone / bank card / ID-like numbers?
                // Keep numeric IDs intact unless they match a strict Chinese mobile (11 digits) or Luhn+BIN card!
                let s = num.to_string();
                if s.len() >= 11 {
                    let scanned = self.mask_string_patterns(&s);
                    if scanned != s {
                        *value = Value::String(scanned);
                        return true;
                    }
                }
                false
            }
            Value::String(s) => {
                if s.is_empty() {
                    return false;
                }
                if let Some(kind) = col_kind {
                    let masked = mask_by_column_kind(s, kind);
                    if masked != *s {
                        *s = masked;
                        return true;
                    }
                    return false;
                }

                // If string holds a JSON object/array, recursively mask both keys and values.
                let trimmed = s.trim();
                if (trimmed.starts_with('{') && trimmed.ends_with('}'))
                    || (trimmed.starts_with('[') && trimmed.ends_with(']'))
                {
                    if let Ok(mut parsed) = serde_json::from_str::<Value>(trimmed) {
                        if self.mask_json_value(&mut parsed) {
                            *s = parsed.to_string();
                            return true;
                        }
                        return false;
                    }
                }

                let masked = self.mask_string_patterns(s);
                if masked != *s {
                    *s = masked;
                    return true;
                }
                false
            }
            Value::Array(_) | Value::Object(_) => {
                if col_kind == Some(ColumnKind::Secret) {
                    *value = Value::String("[REDACTED]".to_string());
                    return true;
                }
                self.mask_json_value(value)
            }
        }
    }

    fn mask_json_value(&self, val: &mut Value) -> bool {
        match val {
            Value::Object(map) => self.mask_json_object(map),
            Value::Array(arr) => {
                let mut changed = false;
                for item in arr.iter_mut() {
                    if self.mask_cell_in_place(item, None) {
                        changed = true;
                    }
                }
                changed
            }
            other => self.mask_cell_in_place(other, None),
        }
    }

    fn mask_json_object(&self, map: &mut Map<String, Value>) -> bool {
        let mut changed = false;
        for (k, v) in map.iter_mut() {
            if self.is_allowed_column(k) {
                continue;
            }
            let kind = self.classify_column(k);
            if self.mask_cell_in_place(v, kind) {
                changed = true;
            }
        }
        changed
    }

    fn mask_string_patterns(&self, input: &str) -> String {
        let mut out = Cow::Borrowed(input);

        // 1. PEM private keys
        if out.contains("PRIVATE KEY") {
            let replaced = pem_private_key_regex()
                .replace_all(&out, "[REDACTED_PRIVATE_KEY]")
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 2. Database / service connection URLs
        if out.contains("://") || out.contains("jdbc:") {
            let replaced = connection_url_regex()
                .replace_all(&out, "[REDACTED_URL]")
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 3. JWT tokens
        if out.contains("eyJ") {
            let replaced = jwt_regex()
                .replace_all(&out, "[REDACTED_JWT]")
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 4. Known API keys / cloud keys / Bearer tokens
        {
            let replaced = api_key_regex()
                .replace_all(&out, "[REDACTED_SECRET]")
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 5. Inline key=value secrets
        if out.contains('=') || out.contains(':') {
            let replaced = kv_secret_regex()
                .replace_all(&out, "$1=[REDACTED]")
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 6. Email addresses
        if out.contains('@') {
            let replaced = email_regex()
                .replace_all(&out, |caps: &Captures<'_>| mask_email(&caps[0]))
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 7. Chinese 18-digit Resident ID Card (strict ISO 7064 MOD 11-2 checksum verified!)
        {
            let replaced = cn_id_candidate_regex()
                .replace_all(&out, |caps: &Captures<'_>| {
                    let prefix = &caps[1];
                    let id = &caps[2];
                    let suffix = &caps[3];
                    if is_valid_cn_id_card(id) {
                        format!("{prefix}{}{suffix}", mask_id_card(id))
                    } else {
                        caps[0].to_string()
                    }
                })
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 8. Bank card / PAN (16-19 digits, Luhn + BIN prefix verified!)
        {
            let strict = self.config.mode == MaskingMode::Strict;
            let replaced = bank_card_candidate_regex()
                .replace_all(&out, |caps: &Captures<'_>| {
                    let prefix = &caps[1];
                    let num = &caps[2];
                    let suffix = &caps[3];
                    if is_valid_bank_card(num, strict) {
                        format!("{prefix}{}{suffix}", mask_bank_card(num))
                    } else {
                        caps[0].to_string()
                    }
                })
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 9. Chinese mainland mobile numbers (11 digits: 1[3-9]x xxxx xxxx)
        {
            let replaced = cn_mobile_regex()
                .replace_all(&out, |caps: &Captures<'_>| {
                    format!("{}{}****{}{}", &caps[1], &caps[2], &caps[3], &caps[4])
                })
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 10. US SSN (XXX-XX-XXXX)
        if out.contains('-') {
            let replaced = us_ssn_regex()
                .replace_all(&out, "${1}***-**-${2}${3}")
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 11. Strict-mode IPv4 addresses
        if self.config.mode == MaskingMode::Strict {
            let replaced = ipv4_regex()
                .replace_all(&out, |caps: &Captures<'_>| {
                    format!("{}{}.*.*{}", &caps[1], &caps[2], &caps[3])
                })
                .into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        // 12. User-supplied custom regexes
        for re in &self.extra_regexes {
            let replaced = re.replace_all(&out, "[REDACTED]").into_owned();
            if replaced != *out {
                out = Cow::Owned(replaced);
            }
        }

        out.into_owned()
    }
}

fn normalize_column_name(raw: &str) -> String {
    let trimmed = raw
        .trim()
        .trim_matches(|c| matches!(c, '"' | '`' | '\'' | '[' | ']'));
    let last_seg = trimmed.rsplit('.').next().unwrap_or(trimmed);

    // Convert camelCase / kebab-case / spaces to lowercase snake_case while preserving Unicode scripts.
    let mut out = String::with_capacity(last_seg.len() + 4);
    let mut prev_was_lower_or_digit = false;
    for ch in last_seg.chars() {
        if ch == '-' || ch == ' ' {
            if !out.ends_with('_') {
                out.push('_');
            }
            prev_was_lower_or_digit = false;
        } else if ch.is_uppercase() {
            if prev_was_lower_or_digit && !out.ends_with('_') {
                out.push('_');
            }
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
            prev_was_lower_or_digit = false;
        } else {
            out.push(ch);
            prev_was_lower_or_digit = ch.is_lowercase() || ch.is_ascii_digit();
        }
    }
    out
}

fn is_metadata_column(norm: &str) -> bool {
    let meta_prefixes = ["is_", "has_", "can_", "enable_", "allow_", "need_"];
    if meta_prefixes.iter().any(|p| norm.starts_with(p)) {
        return true;
    }
    let meta_suffixes = [
        "_at",
        "_time",
        "_date",
        "_timestamp",
        "_count",
        "_cnt",
        "_flag",
        "_status",
        "_state",
        "_type",
        "_len",
        "_length",
        "_verified",
        "_enabled",
        "_expired",
        "_expire",
        "_ttl",
        "_version",
    ];
    meta_suffixes.iter().any(|s| norm.ends_with(s))
}

fn matches_any_token(norm: &str, patterns: &[&str]) -> bool {
    patterns.iter().any(|pat| norm.contains(pat))
}

fn mask_by_column_kind(raw: &str, kind: ColumnKind) -> String {
    match kind {
        ColumnKind::Secret => "[REDACTED]".to_string(),
        ColumnKind::Phone => mask_phone(raw),
        ColumnKind::Email => mask_email(raw),
        ColumnKind::IdCard => mask_id_card(raw),
        ColumnKind::BankCard => mask_bank_card(raw),
        ColumnKind::PersonalName => mask_personal_name(raw),
        ColumnKind::Address => mask_address(raw),
        ColumnKind::Ip => mask_ip(raw),
    }
}

fn mask_phone(s: &str) -> String {
    let trimmed = s.trim();
    let digits: Vec<char> = trimmed.chars().filter(|c| c.is_ascii_digit()).collect();
    if digits.len() >= 7 {
        let keep_head = if digits.len() == 11 { 3 } else { 3.min(digits.len() - 4) };
        let keep_tail = 4;
        let head: String = digits[..keep_head].iter().collect();
        let tail: String = digits[digits.len() - keep_tail..].iter().collect();
        if trimmed.starts_with('+') {
            format!("+{head}****{tail}")
        } else {
            format!("{head}****{tail}")
        }
    } else if trimmed.is_empty() {
        String::new()
    } else {
        "***".to_string()
    }
}

fn mask_email(s: &str) -> String {
    let trimmed = s.trim();
    let Some((local, domain)) = trimmed.split_once('@') else {
        return "[REDACTED]".to_string();
    };
    let first = local.chars().next().map(|c| c.to_string()).unwrap_or_default();
    format!("{first}***@{domain}")
}

fn mask_id_card(s: &str) -> String {
    let trimmed = s.trim();
    // Preserve US SSN format (`123-45-6789` -> `***-**-6789`)
    let bytes = trimmed.as_bytes();
    if bytes.len() == 11
        && bytes[3] == b'-'
        && bytes[6] == b'-'
        && bytes[0..3].iter().all(u8::is_ascii_digit)
        && bytes[4..6].iter().all(u8::is_ascii_digit)
        && bytes[7..11].iter().all(u8::is_ascii_digit)
    {
        return format!("***-**-{}", &trimmed[7..11]);
    }

    let chars: Vec<char> = trimmed.chars().collect();
    if chars.len() >= 10 {
        let head: String = chars[..4].iter().collect();
        let tail: String = chars[chars.len() - 4..].iter().collect();
        let stars = "*".repeat(chars.len() - 8);
        format!("{head}{stars}{tail}")
    } else if chars.len() >= 4 {
        let head: String = chars[..1].iter().collect();
        let tail: String = chars[chars.len() - 1..].iter().collect();
        format!("{head}****{tail}")
    } else {
        "****".to_string()
    }
}

fn mask_bank_card(s: &str) -> String {
    let clean: Vec<char> = s
        .trim()
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .collect();
    if clean.len() >= 12 {
        let head: String = clean[..4].iter().collect();
        let tail: String = clean[clean.len() - 4..].iter().collect();
        let stars = "*".repeat(clean.len() - 8);
        format!("{head}{stars}{tail}")
    } else if clean.len() >= 6 {
        let head: String = clean[..2].iter().collect();
        let tail: String = clean[clean.len() - 2..].iter().collect();
        format!("{head}****{tail}")
    } else {
        "****".to_string()
    }
}

fn mask_personal_name(s: &str) -> String {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed.contains(' ') {
        return trimmed
            .split_whitespace()
            .map(|word| {
                let mut chars = word.chars();
                match chars.next() {
                    Some(first) => format!("{first}***"),
                    None => String::new(),
                }
            })
            .collect::<Vec<_>>()
            .join(" ");
    }
    let chars: Vec<char> = trimmed.chars().collect();
    match chars.len() {
        0 => String::new(),
        1 => "*".to_string(),
        n => format!("{}{}", chars[0], "*".repeat(n - 1)),
    }
}

fn mask_address(s: &str) -> String {
    let chars: Vec<char> = s.trim().chars().collect();
    if chars.len() > 10 {
        let head: String = chars[..6].iter().collect();
        format!("{head}****")
    } else if chars.is_empty() {
        String::new()
    } else {
        "[REDACTED]".to_string()
    }
}

fn mask_ip(s: &str) -> String {
    let parts: Vec<&str> = s.trim().split('.').collect();
    if parts.len() == 4 {
        format!("{}.{}.*.*", parts[0], parts[1])
    } else {
        "[REDACTED_IP]".to_string()
    }
}

/// Validate Chinese 18-digit Resident ID Card (GB 11643-1999 / ISO 7064 MOD 11-2 checksum).
pub fn is_valid_cn_id_card(id: &str) -> bool {
    let bytes = id.as_bytes();
    if bytes.len() != 18 {
        return false;
    }
    if !bytes[..17].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let province: u32 = match id[0..2].parse() {
        Ok(p) => p,
        Err(_) => return false,
    };
    if !(11..=82).contains(&province) {
        return false;
    }
    let year: u32 = id[6..10].parse().unwrap_or(0);
    let month: u32 = id[10..12].parse().unwrap_or(0);
    let day: u32 = id[12..14].parse().unwrap_or(0);
    if !(1900..=2099).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }

    const WEIGHTS: [u32; 17] = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
    const CHECK_CHARS: [u8; 11] = *b"10X98765432";

    let sum: u32 = bytes[..17]
        .iter()
        .enumerate()
        .map(|(i, &b)| u32::from(b - b'0') * WEIGHTS[i])
        .sum();
    let expected = CHECK_CHARS[(sum % 11) as usize];
    bytes[17].to_ascii_uppercase() == expected
}

/// Validate bank card / PAN with Luhn checksum + known card network BIN prefix (in standard mode).
pub fn is_valid_bank_card(raw: &str, strict: bool) -> bool {
    let digits: Vec<u8> = raw
        .bytes()
        .filter(u8::is_ascii_digit)
        .map(|b| b - b'0')
        .collect();
    if !(16..=19).contains(&digits.len()) {
        return false;
    }
    if !strict && !has_known_card_bin(&digits) {
        return false;
    }
    passes_luhn(&digits)
}

fn has_known_card_bin(digits: &[u8]) -> bool {
    if digits.len() < 4 {
        return false;
    }
    let d1 = digits[0];
    let d2 = digits[0] * 10 + digits[1];
    let d4 = u16::from(digits[0]) * 1000
        + u16::from(digits[1]) * 100
        + u16::from(digits[2]) * 10
        + u16::from(digits[3]);

    // Visa (4), UnionPay (62), Mastercard (51-55, 2221-2720), MIR (2200-2204), Amex (34, 37), Discover (6011, 65), JCB (3528-3589)
    d1 == 4
        || d2 == 62
        || (51..=55).contains(&d2)
        || (2200..=2204).contains(&d4)
        || (2221..=2720).contains(&d4)
        || d2 == 34
        || d2 == 37
        || d4 == 6011
        || d2 == 65
        || (3528..=3589).contains(&d4)
}

fn passes_luhn(digits: &[u8]) -> bool {
    let mut sum: u32 = 0;
    let mut double = false;
    for &d in digits.iter().rev() {
        let mut v = u32::from(d);
        if double {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        double = !double;
    }
    sum % 10 == 0
}

// --- Compiled regexes ---

fn pem_private_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----")
            .unwrap()
    })
}

fn connection_url_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)(?:jdbc:[a-z0-9+._-]+:[^\s"'<>)]+|(?:postgres(?:ql)?|mysql|mariadb|redis|rediss|mongodb(?:\+srv)?|amqp)://[^\s"'<>)]+)"#,
        )
        .unwrap()
    })
}

fn jwt_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b").unwrap()
    })
}

fn api_key_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"\b(?:sk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}|(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{16,}|AKIA[0-9A-Z]{16}|LTAI[A-Za-z0-9]{16,}|gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{35}|xox[baprs]-[A-Za-z0-9-]{10,}|Bearer\s+[A-Za-z0-9._-]{20,})\b",
        )
        .unwrap()
    })
}

fn kv_secret_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r#"(?i)\b(password|passwd|pwd|app_secret|client_secret|api_key|apikey|access_token|refresh_token|secret_key)\s*[:=]\s*[^\s&;,'")}\]]+"#,
        )
        .unwrap()
    })
}

fn email_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b").unwrap())
}

fn cn_mobile_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(^|[^0-9])(1[3-9]\d)\d{4}(\d{4})($|[^0-9])").unwrap())
}

fn cn_id_candidate_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(^|[^0-9A-Za-z])(\d{17}[0-9Xx])($|[^0-9A-Za-z])").unwrap())
}

fn bank_card_candidate_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(^|[^0-9])(\d{16,19})($|[^0-9])").unwrap())
}

fn us_ssn_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"(^|[^0-9])\d{3}-\d{2}-(\d{4})($|[^0-9])").unwrap())
}

fn ipv4_regex() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(^|[^0-9.])(\d{1,3}\.\d{1,3})\.\d{1,3}\.\d{1,3}($|[^0-9.])").unwrap()
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn masks_sensitive_columns_and_preserves_metadata_columns() {
        let masker = DataMasker::new(MaskingConfig::default());
        let cols: Vec<String> = vec![
            "id",
            "password_hash",
            "password_updated_at",
            "phoneNumber",
            "email",
            "email_verified",
            "id_card",
            "bank_card",
            "real_name",
            "shipping_address",
            "order_no",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let mut rows = vec![vec![
            json!(1001),
            json!("$2b$12$abcdef123456"),
            json!("2026-01-01T00:00:00Z"),
            json!("13812345678"),
            json!("alice.wang@example.com"),
            json!(true),
            json!("11010519491231002X"),
            json!("6222021234567890123"),
            json!("张三丰"),
            json!("上海市浦东新区张江高科技园区88号"),
            json!("1845678901234567890"), // 19-digit Snowflake order ID must NOT be masked
        ]];

        let count = masker.mask_rows(&cols, &mut rows);
        assert_eq!(count, 7);
        assert_eq!(rows[0][0], json!(1001));
        assert_eq!(rows[0][1], json!("[REDACTED]"));
        assert_eq!(rows[0][2], json!("2026-01-01T00:00:00Z"));
        assert_eq!(rows[0][3], json!("138****5678"));
        assert_eq!(rows[0][4], json!("a***@example.com"));
        assert_eq!(rows[0][5], json!(true));
        assert_eq!(rows[0][6], json!("1101**********002X"));
        assert_eq!(rows[0][7], json!("6222***********0123"));
        assert_eq!(rows[0][8], json!("张**"));
        assert_eq!(rows[0][9], json!("上海市浦东新****"));
        assert_eq!(rows[0][10], json!("1845678901234567890"));
    }

    #[test]
    fn masks_aliased_columns_and_nested_json_payloads() {
        let masker = DataMasker::new(MaskingConfig::default());
        let cols = vec!["col1".to_string(), "payload_text".to_string(), "meta_json".to_string()];

        // Valid Chinese ID (11010519491231002X) + valid UnionPay Luhn card (6222020200012345679 -> let's test helper)
        let mut rows = vec![vec![
            json!("contact 13987654321 or bob@corp.cn key sk-proj-1234567890abcdefghij"),
            json!(r#"{"realName":"李四","api_key":"secret_abc","mobile":"18600001111"}"#),
            json!({"token": "tok_999", "nested": {"id_card": "11010519491231002X", "status": "ACTIVE"}}),
        ]];

        let count = masker.mask_rows(&cols, &mut rows);
        assert_eq!(count, 3);

        let col1 = rows[0][0].as_str().unwrap();
        assert!(col1.contains("139****4321"));
        assert!(col1.contains("b***@corp.cn"));
        assert!(col1.contains("[REDACTED_SECRET]"));
        assert!(!col1.contains("13987654321"));
        assert!(!col1.contains("sk-proj-1234567890abcdefghij"));

        let payload_str = rows[0][1].as_str().unwrap();
        assert!(!payload_str.contains("李四"));
        assert!(!payload_str.contains("secret_abc"));
        assert!(!payload_str.contains("18600001111"));
        assert!(payload_str.contains("186****1111"));

        let meta = &rows[0][2];
        assert_eq!(meta["token"], json!("[REDACTED]"));
        assert_eq!(meta["nested"]["id_card"], json!("1101**********002X"));
        assert_eq!(meta["nested"]["status"], json!("ACTIVE"));
    }

    #[test]
    fn checksum_prevents_false_positives_on_non_id_18_digit_numbers() {
        assert!(is_valid_cn_id_card("11010519491231002X"));
        assert!(!is_valid_cn_id_card("110105194912310021")); // invalid checksum
        assert!(!is_valid_cn_id_card("999999202612150001")); // invalid province
        assert!(!is_valid_cn_id_card("184567890123456789")); // snowflake-like

        // Valid Visa Luhn test card (4111111111111111)
        assert!(is_valid_bank_card("4111111111111111", false));
        // Invalid Luhn
        assert!(!is_valid_bank_card("4111111111111112", false));
        // Snowflake ID starting with 18 is not a known card BIN in standard mode
        assert!(!is_valid_bank_card("1845678901234567890", false));
    }

    #[test]
    fn respects_extra_columns_allow_columns_custom_regex_and_off_mode() {
        let mut cfg = MaskingConfig::default();
        cfg.extra_columns.insert("salary".to_string());
        cfg.allow_columns.insert("email".to_string());
        cfg.extra_regexes.push(r"EMP-\d{6}".to_string());

        let masker = DataMasker::new(cfg);
        let cols = vec!["salary".to_string(), "email".to_string(), "note".to_string()];
        let mut rows = vec![vec![
            json!(50000),
            json!("public@company.com"),
            json!("Employee EMP-123456 approved"),
        ]];

        let count = masker.mask_rows(&cols, &mut rows);
        assert_eq!(count, 2);
        assert_eq!(rows[0][0], json!("[REDACTED]"));
        assert_eq!(rows[0][1], json!("public@company.com")); // exempted
        assert_eq!(rows[0][2], json!("Employee [REDACTED] approved"));

        // Mode Off disables all masking
        let mut off_cfg = MaskingConfig::default();
        off_cfg.mode = MaskingMode::Off;
        let off_masker = DataMasker::new(off_cfg);
        let mut rows2 = vec![vec![json!("13812345678")]];
        assert_eq!(off_masker.mask_rows(&["phone".to_string()], &mut rows2), 0);
        assert_eq!(rows2[0][0], json!("13812345678"));
    }

    #[test]
    fn masks_secrets_tokens_chinese_columns_and_strict_mode_ips() {
        let mut strict_cfg = MaskingConfig::default();
        strict_cfg.mode = MaskingMode::Strict;
        let masker = DataMasker::new(strict_cfg);

        let cols: Vec<String> = vec![
            "手机号",
            "身份证号",
            "username",
            "client_ip",
            "log_line",
            "nullable_secret",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U";
        let mut rows = vec![vec![
            json!(13812345678i64),
            json!("11010519491231002X"),
            json!("alice_admin"),
            json!("10.24.55.99"),
            json!(format!(
                "jwt={jwt} aws=AKIAIOSFODNN7EXAMPLE ali=LTAI5tAbCdEfGhIjKlMnOpQr gh=ghp_1234567890abcdefghijklmno ssn=123-45-6789 db=postgres://u:p@10.0.0.1/app ip=192.168.10.20"
            )),
            json!(null),
        ]];

        let count = masker.mask_rows(&cols, &mut rows);
        assert_eq!(count, 5);
        assert_eq!(rows[0][0], json!("138****5678"));
        assert_eq!(rows[0][1], json!("1101**********002X"));
        assert_eq!(rows[0][2], json!("a**********"));
        assert_eq!(rows[0][3], json!("10.24.*.*"));
        assert_eq!(rows[0][5], json!(null)); // NULL stays NULL

        let log = rows[0][4].as_str().unwrap();
        for leaked in [
            jwt,
            "AKIAIOSFODNN7EXAMPLE",
            "LTAI5tAbCdEfGhIjKlMnOpQr",
            "ghp_1234567890abcdefghijklmno",
            "123-45-6789",
            "postgres://",
            "192.168.10.20",
        ] {
            assert!(!log.contains(leaked), "Leaked secret '{leaked}' in log: {log}");
        }
        assert!(log.contains("[REDACTED_JWT]"));
        assert!(log.contains("[REDACTED_SECRET]"));
        assert!(log.contains("[REDACTED_URL]"));
        assert!(log.contains("***-**-6789"));
        assert!(log.contains("192.168.*.*"));
    }

    #[test]
    fn masks_us_and_spanish_localized_columns() {
        let masker = DataMasker::new(MaskingConfig::default());
        let cols: Vec<String> = vec![
            "ssn",
            "phone_number",
            "full_name",
            "shipping_address",
            "contrasena",
            "telefono",
            "correo",
            "dni",
            "curp",
            "cuenta_bancaria",
            "nombre_completo",
            "direccion",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let mut rows = vec![vec![
            json!("123-45-6789"),
            json!("(415) 555-0199"),
            json!("Alice Johnson"),
            json!("742 Evergreen Terrace, Springfield, IL 62704"),
            json!("MiClaveSecreta!"),
            json!("+34 612 345 678"),
            json!("carlos.garcia@ejemplo.es"),
            json!("12345678Z"),
            json!("GARC850101HDFRRL09"),
            json!("ES9121000418450200051332"),
            json!("Carlos García"),
            json!("Calle Gran Vía 28, 28013 Madrid"),
        ]];

        let count = masker.mask_rows(&cols, &mut rows);
        assert_eq!(count, 12);
        assert_eq!(rows[0][0], json!("***-**-6789"));
        assert_eq!(rows[0][1], json!("415****0199"));
        assert_eq!(rows[0][2], json!("A*** J***"));
        assert_eq!(rows[0][3], json!("742 Ev****"));
        assert_eq!(rows[0][4], json!("[REDACTED]"));
        assert_eq!(rows[0][5], json!("+346****5678"));
        assert_eq!(rows[0][6], json!("c***@ejemplo.es"));
        assert_eq!(rows[0][7], json!("1****Z"));
        assert_eq!(rows[0][8], json!("GARC**********RL09"));
        assert_eq!(rows[0][9], json!("ES91****************1332"));
        assert_eq!(rows[0][10], json!("C*** G***"));
        assert_eq!(rows[0][11], json!("Calle ****"));
    }

    #[test]
    fn masks_korean_russian_and_japanese_localized_columns() {
        let masker = DataMasker::new(MaskingConfig::default());
        let cols: Vec<String> = vec![
            // Korean
            "비밀번호",
            "휴대폰",
            "이메일",
            "주민등록번호",
            "계좌번호",
            "성명",
            "주소",
            // Russian (including uppercase Cyrillic!)
            "Пароль",
            "Телефон",
            "Почта",
            "Паспорт",
            "Номер_карты",
            "ФИО",
            "Адрес",
            // Japanese
            "パスワード",
            "電話番号",
            "メールアドレス",
            "マイナンバー",
            "カード番号",
            "氏名",
            "住所",
        ]
        .into_iter()
        .map(String::from)
        .collect();

        let mut rows = vec![vec![
            // Korean
            json!("SecretKr!2026"),
            json!("010-1234-5678"),
            json!("minsu.kim@example.kr"),
            json!("900101-1234567"),
            json!("110-123-456789"),
            json!("김민수"),
            json!("서울특별시 강남구 테헤란로 123"),
            // Russian
            json!("SecretRu!2026"),
            json!("+7 916 123-45-67"),
            json!("ivan.petrov@example.ru"),
            json!("4510 123456"),
            json!("2202 2006 1234 5678"),
            json!("Иван Петров"),
            json!("ул. Тверская, д. 12, Москва"),
            // Japanese
            json!("SecretJp!2026"),
            json!("090-1234-5678"),
            json!("taro.yamada@example.jp"),
            json!("1234-5678-9012"),
            json!("3528-1111-2222-3333"),
            json!("山田太郎"),
            json!("東京都渋谷区道玄坂1-2-3"),
        ]];

        let count = masker.mask_rows(&cols, &mut rows);
        assert_eq!(count, 21);

        // Korean assertions
        assert_eq!(rows[0][0], json!("[REDACTED]"));
        assert_eq!(rows[0][1], json!("010****5678"));
        assert_eq!(rows[0][2], json!("m***@example.kr"));
        assert_eq!(rows[0][3], json!("9001******4567"));
        assert_eq!(rows[0][4], json!("1101****6789"));
        assert_eq!(rows[0][5], json!("김**"));
        assert_eq!(rows[0][6], json!("서울특별시 ****"));

        // Russian assertions
        assert_eq!(rows[0][7], json!("[REDACTED]"));
        assert_eq!(rows[0][8], json!("+791****4567"));
        assert_eq!(rows[0][9], json!("i***@example.ru"));
        assert_eq!(rows[0][10], json!("4510***3456"));
        assert_eq!(rows[0][11], json!("2202********5678"));
        assert_eq!(rows[0][12], json!("И*** П***"));
        assert_eq!(rows[0][13], json!("ул. Тв****"));

        // Japanese assertions
        assert_eq!(rows[0][14], json!("[REDACTED]"));
        assert_eq!(rows[0][15], json!("090****5678"));
        assert_eq!(rows[0][16], json!("t***@example.jp"));
        assert_eq!(rows[0][17], json!("1234******9012"));
        assert_eq!(rows[0][18], json!("3528********3333"));
        assert_eq!(rows[0][19], json!("山***"));
        assert_eq!(rows[0][20], json!("東京都渋谷区****"));
    }
}
