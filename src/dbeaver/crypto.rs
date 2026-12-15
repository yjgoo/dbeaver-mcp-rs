use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use aes::Aes128;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use serde::Deserialize;
use thiserror::Error;

type Aes128CbcDec = cbc::Decryptor<Aes128>;
type Aes128CbcEnc = cbc::Encryptor<Aes128>;

/// DBeaver's built-in default AES-128 key for `credentials-config.json`.
pub const DEFAULT_KEY_HEX: &str = "babb4a9f774ab853c96c2d653dfe544a";
/// DBeaver's built-in default IV (first 16 decrypted bytes are discarded as random IV block).
pub const DEFAULT_IV_HEX: &str = "00000000000000000000000000000000";

#[derive(Debug, Error)]
pub enum CryptoError {
    #[error("failed to read credentials file")]
    Io,
    #[error("failed to decrypt credentials file")]
    Decrypt,
    #[error("decrypted credentials payload is too short")]
    PayloadTooShort,
    #[error("decrypted credentials payload is not valid UTF-8")]
    InvalidUtf8,
    #[error("failed to parse credentials JSON")]
    InvalidJson,
}

/// Credentials decrypted in memory; Debug intentionally redacts all fields.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Credentials {
    pub user: String,
    pub password: String,
}

impl fmt::Debug for Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Credentials")
            .field("user", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .finish()
    }
}

#[derive(Debug, Deserialize)]
pub struct AuthConnectionData {
    #[serde(rename = "#connection")]
    pub connection: Option<AuthConnection>,
}

#[derive(Debug, Deserialize)]
pub struct AuthConnection {
    #[serde(default)]
    pub user: Option<String>,
    #[serde(default)]
    pub password: Option<String>,
}

/// Decrypt a DBeaver `credentials-config.json` file into a map of connection ID -> credentials.
pub fn decrypt_credentials_file(path: &Path) -> Result<HashMap<String, Credentials>, CryptoError> {
    let ciphertext = std::fs::read(path).map_err(|_| CryptoError::Io)?;
    decrypt_credentials_bytes(&ciphertext)
}

/// Decrypt raw bytes from a DBeaver `credentials-config.json`.
pub fn decrypt_credentials_bytes(
    ciphertext: &[u8],
) -> Result<HashMap<String, Credentials>, CryptoError> {
    let key = hex::decode(DEFAULT_KEY_HEX).expect("valid static hex key");
    let iv = hex::decode(DEFAULT_IV_HEX).expect("valid static hex iv");

    let mut buf = ciphertext.to_vec();
    let decrypted = Aes128CbcDec::new_from_slices(&key, &iv)
        .map_err(|_| CryptoError::Decrypt)?
        .decrypt_padded_mut::<Pkcs7>(&mut buf)
        .map_err(|_| CryptoError::Decrypt)?;

    // DBeaver prepends a 16-byte random IV block before encrypting with zero IV.
    if decrypted.len() <= 16 {
        return Err(CryptoError::PayloadTooShort);
    }

    let json_text = std::str::from_utf8(&decrypted[16..])
        .map_err(|_| CryptoError::InvalidUtf8)?
        .trim();

    let raw_map: HashMap<String, AuthConnectionData> =
        serde_json::from_str(json_text).map_err(|_| CryptoError::InvalidJson)?;

    let mut result = HashMap::with_capacity(raw_map.len());
    for (id, data) in raw_map {
        if let Some(conn) = data.connection {
            result.insert(
                id,
                Credentials {
                    user: conn.user.unwrap_or_default(),
                    password: conn.password.unwrap_or_default(),
                },
            );
        }
    }

    Ok(result)
}

/// Encrypt a JSON string into DBeaver's `credentials-config.json` format (for testing).
pub fn encrypt_credentials_bytes(json_text: &str) -> Vec<u8> {
    let key = hex::decode(DEFAULT_KEY_HEX).expect("valid static hex key");
    let iv = hex::decode(DEFAULT_IV_HEX).expect("valid static hex iv");

    let mut plaintext = Vec::with_capacity(16 + json_text.len());
    // 16-byte dummy random IV prefix block (matching DBeaver format)
    plaintext.extend_from_slice(b"0123456789abcdef");
    plaintext.extend_from_slice(json_text.as_bytes());

    let msg_len = plaintext.len();
    let padded_cap = msg_len + 16;
    plaintext.resize(padded_cap, 0u8);

    let encrypted = Aes128CbcEnc::new_from_slices(&key, &iv)
        .expect("valid key/iv")
        .encrypt_padded_mut::<Pkcs7>(&mut plaintext, msg_len)
        .expect("valid padding");

    encrypted.to_vec()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip_encrypt_and_decrypt_credentials() {
        let json = r##"{
            "conn-1": {
                "#connection": {
                    "user": "readonly_user",
                    "password": "s3cr3t!Password"
                }
            },
            "conn-2": {
                "#connection": {
                    "user": "pg_user"
                }
            }
        }"##;

        let encrypted = encrypt_credentials_bytes(json);
        assert!(encrypted.len() >= 32);

        let map = decrypt_credentials_bytes(&encrypted).expect("decrypt should succeed");
        assert_eq!(map.len(), 2);
        assert_eq!(map["conn-1"].user, "readonly_user");
        assert_eq!(map["conn-1"].password, "s3cr3t!Password");
        assert_eq!(map["conn-2"].user, "pg_user");
        assert_eq!(map["conn-2"].password, "");

        let debug_str = format!("{:?}", map["conn-1"]);
        assert!(!debug_str.contains("readonly_user"));
        assert!(!debug_str.contains("s3cr3t!Password"));
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_truncated_or_corrupt_ciphertext() {
        assert!(decrypt_credentials_bytes(&[1, 2, 3]).is_err());
        assert!(decrypt_credentials_bytes(&[0u8; 16]).is_err());
    }
}
