use std::collections::HashMap;
use std::fmt;
use std::path::Path;

use aes::Aes128;
use cbc::cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use serde::Deserialize;
use serde_json::Value;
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

/// Database credentials decrypted in memory; Debug intentionally redacts all fields.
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

/// SSH tunnel secrets decrypted from `network/ssh_tunnel` in `credentials-config.json`.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct SshTunnelSecrets {
    pub user: Option<String>,
    pub password: Option<String>,
    pub key_value: Option<String>,
    pub jump_passwords: HashMap<usize, String>,
}

impl fmt::Debug for SshTunnelSecrets {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshTunnelSecrets")
            .field("user", &"[REDACTED]")
            .field("password", &"[REDACTED]")
            .field("key_value", &"[REDACTED]")
            .field("jump_passwords_count", &self.jump_passwords.len())
            .finish()
    }
}

/// All decrypted secrets for a single DBeaver connection ID.
#[derive(Clone, Default, Debug)]
pub struct ConnectionSecrets {
    pub connection: Option<Credentials>,
    pub ssh_tunnel: Option<SshTunnelSecrets>,
}

#[derive(Debug, Deserialize)]
struct RawAuthConnectionData {
    #[serde(rename = "#connection")]
    connection: Option<RawAuthConnection>,
    #[serde(rename = "network/ssh_tunnel")]
    ssh_tunnel: Option<RawAuthSshTunnel>,
}

#[derive(Debug, Deserialize)]
struct RawAuthConnection {
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    password: Option<String>,
}

#[derive(Debug, Deserialize)]
struct RawAuthSshTunnel {
    #[serde(default)]
    user: Option<String>,
    #[serde(default)]
    password: Option<String>,
    #[serde(default, rename = "keyValue")]
    key_value: Option<String>,
    #[serde(flatten)]
    extra: HashMap<String, Value>,
}

/// Decrypt a DBeaver `credentials-config.json` file into a map of connection ID -> secrets.
pub fn decrypt_credentials_file(
    path: &Path,
) -> Result<HashMap<String, ConnectionSecrets>, CryptoError> {
    let ciphertext = std::fs::read(path).map_err(|_| CryptoError::Io)?;
    decrypt_credentials_bytes(&ciphertext)
}

/// Decrypt raw bytes from a DBeaver `credentials-config.json`.
pub fn decrypt_credentials_bytes(
    ciphertext: &[u8],
) -> Result<HashMap<String, ConnectionSecrets>, CryptoError> {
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

    let raw_map: HashMap<String, RawAuthConnectionData> =
        serde_json::from_str(json_text).map_err(|_| CryptoError::InvalidJson)?;

    let mut result = HashMap::with_capacity(raw_map.len());
    for (id, data) in raw_map {
        let connection = data.connection.map(|c| Credentials {
            user: c.user.unwrap_or_default(),
            password: c.password.unwrap_or_default(),
        });

        let ssh_tunnel = data.ssh_tunnel.map(|s| {
            let mut jump_passwords = HashMap::new();
            for (k, v) in s.extra {
                if let Some(idx) = parse_jump_password_key(&k) {
                    let val_str = match v {
                        Value::String(st) => Some(st),
                        Value::Number(n) => Some(n.to_string()),
                        _ => None,
                    };
                    if let Some(pass) = val_str {
                        jump_passwords.insert(idx, pass);
                    }
                }
            }
            SshTunnelSecrets {
                user: s.user,
                password: s.password,
                key_value: s.key_value,
                jump_passwords,
            }
        });

        result.insert(
            id,
            ConnectionSecrets {
                connection,
                ssh_tunnel,
            },
        );
    }

    Ok(result)
}

fn parse_jump_password_key(key: &str) -> Option<usize> {
    let rest = key.strip_prefix("jumpServer")?;
    let idx_str = rest.strip_suffix(".password")?;
    idx_str.parse::<usize>().ok()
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
    fn round_trip_encrypt_and_decrypt_credentials_with_ssh_and_jumps() {
        let json = r##"{
            "conn-1": {
                "#connection": {
                    "user": "readonly_user",
                    "password": "s3cr3t!Password"
                },
                "network/ssh_tunnel": {
                    "user": "bastion_user",
                    "password": "ssh_final_password",
                    "jumpServer0.password": "jump0_secret",
                    "jumpServer1.password": "jump1_secret"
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

        let c1 = map["conn-1"].connection.as_ref().unwrap();
        assert_eq!(c1.user, "readonly_user");
        assert_eq!(c1.password, "s3cr3t!Password");

        let ssh1 = map["conn-1"].ssh_tunnel.as_ref().unwrap();
        assert_eq!(ssh1.user.as_deref(), Some("bastion_user"));
        assert_eq!(ssh1.password.as_deref(), Some("ssh_final_password"));
        assert_eq!(
            ssh1.jump_passwords.get(&0).map(String::as_str),
            Some("jump0_secret")
        );
        assert_eq!(
            ssh1.jump_passwords.get(&1).map(String::as_str),
            Some("jump1_secret")
        );

        let c2 = map["conn-2"].connection.as_ref().unwrap();
        assert_eq!(c2.user, "pg_user");
        assert_eq!(c2.password, "");

        let debug_str = format!("{:?}", map["conn-1"]);
        for secret in [
            "readonly_user",
            "s3cr3t!Password",
            "bastion_user",
            "ssh_final_password",
            "jump0_secret",
            "jump1_secret",
        ] {
            assert!(!debug_str.contains(secret), "Debug leaked '{secret}'");
        }
        assert!(debug_str.contains("[REDACTED]"));
    }

    #[test]
    fn rejects_truncated_or_corrupt_ciphertext() {
        assert!(decrypt_credentials_bytes(&[1, 2, 3]).is_err());
        assert!(decrypt_credentials_bytes(&[0u8; 16]).is_err());
    }
}
