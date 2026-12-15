use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use russh::client::{self, AuthResult, Handle, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::AgentClient;
use russh::keys::agent::AgentIdentity;
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, decode_secret_key, load_secret_key};
use russh::{Disconnect, Preferred};
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpListener;
use tokio::sync::watch;

/// Ordered chain of SSH hops (jump servers followed by the final bastion server).
#[derive(Clone)]
pub struct SshSettings {
    pub hops: Vec<SshHop>,
    /// Optional override of the remote database host (DBeaver SSH `remoteHost`).
    pub remote_host: Option<String>,
    /// Optional override of the remote database port (DBeaver SSH `remotePort`).
    pub remote_port: Option<u16>,
}

impl fmt::Debug for SshSettings {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshSettings")
            .field("hops_count", &self.hops.len())
            .field("remote_host", &self.remote_host.as_ref().map(|_| "[REDACTED]"))
            .field("remote_port", &self.remote_port.map(|_| "[REDACTED]"))
            .finish()
    }
}

/// A single SSH hop. Debug redacts host, port, username, and authentication secrets.
#[derive(Clone)]
pub struct SshHop {
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: SshAuth,
}

impl fmt::Debug for SshHop {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshHop")
            .field("host", &"[REDACTED]")
            .field("port", &"[REDACTED]")
            .field("user", &"[REDACTED]")
            .field("auth", &self.auth)
            .finish()
    }
}

#[derive(Clone)]
pub enum SshAuth {
    Password(Option<String>),
    PublicKey {
        key_path: Option<PathBuf>,
        key_value: Option<String>,
        passphrase: Option<String>,
    },
    Agent,
}

impl fmt::Debug for SshAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SshAuth::Password(p) => f
                .debug_tuple("Password")
                .field(&p.as_ref().map(|_| "[REDACTED]"))
                .finish(),
            SshAuth::PublicKey {
                key_path,
                key_value,
                passphrase,
            } => f
                .debug_struct("PublicKey")
                .field("has_key_path", &key_path.is_some())
                .field("has_key_value", &key_value.is_some())
                .field("has_passphrase", &passphrase.is_some())
                .finish(),
            SshAuth::Agent => write!(f, "Agent"),
        }
    }
}

/// Privacy-safe SSH errors: intentionally never embed hosts, ports, usernames, passwords, or paths.
#[derive(Debug, Error)]
pub enum SshError {
    #[error("SSH hop {hop}: timed out while connecting")]
    Timeout { hop: usize },
    #[error("SSH hop {hop}: connection failed")]
    Connect { hop: usize },
    #[error("SSH hop {hop}: authentication failed")]
    Authentication { hop: usize },
    #[error("SSH hop {hop}: private key could not be loaded or decrypted")]
    PrivateKey { hop: usize },
    #[error("SSH hop {hop}: no usable SSH agent or agent key accepted")]
    Agent { hop: usize },
    #[error("SSH hop {hop}: port forwarding refused or unreachable")]
    Forwarding { hop: usize },
    #[error("SSH configuration has no hops")]
    EmptyHops,
    #[error("failed to bind local loopback tunnel listener")]
    LocalBind,
}

impl SshError {
    pub fn is_timeout(&self) -> bool {
        matches!(self, SshError::Timeout { .. })
    }
}

/// Check quickly whether a private key file appears encrypted and thus requires a passphrase.
pub fn is_key_file_encrypted(path: &Path) -> bool {
    let Ok(content) = std::fs::read_to_string(path) else {
        return false;
    };
    is_key_content_encrypted(&content)
}

/// Check whether private key text (OpenSSH, PEM, PKCS#8, or PuTTY `.ppk`) requires a passphrase.
pub fn is_key_content_encrypted(content: &str) -> bool {
    let trimmed = content.trim();
    // Fast header checks for PEM / PKCS#8 / PuTTY
    if trimmed.contains("BEGIN ENCRYPTED PRIVATE KEY")
        || trimmed.contains("Proc-Type: 4,ENCRYPTED")
    {
        return true;
    }
    if trimmed.starts_with("PuTTY-User-Key-File-") {
        for line in trimmed.lines() {
            if let Some(enc) = line.strip_prefix("Encryption:") {
                return !enc.trim().eq_ignore_ascii_case("none");
            }
        }
    }
    // Authoritative check for OpenSSH / other formats: attempt decoding with no passphrase.
    match decode_secret_key(trimmed, None) {
        Ok(_) => false,
        Err(err) => {
            let msg = err.to_string().to_ascii_lowercase();
            msg.contains("encrypt")
                || msg.contains("password")
                || msg.contains("passphrase")
                || msg.contains("decrypt")
                || msg.contains("key")
        }
    }
}

/// Probe whether any supported local SSH agent is reachable (`SSH_AUTH_SOCK`, Windows OpenSSH Agent, or Pageant).
pub async fn probe_agent_available() -> bool {
    #[cfg(unix)]
    {
        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK") {
            if !sock.trim().is_empty() && AgentClient::connect_uds(sock).await.is_ok() {
                return true;
            }
        }
        false
    }

    #[cfg(windows)]
    {
        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK") {
            let trimmed = sock.trim();
            if !trimmed.is_empty() {
                if AgentClient::connect_named_pipe(trimmed).await.is_ok() {
                    return true;
                }
            }
        }
        if Path::new(r"\\.\pipe\openssh-ssh-agent").exists()
            && AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent")
                .await
                .is_ok()
        {
            return true;
        }
        AgentClient::connect_pageant().await.is_ok()
    }
}

struct TunnelClientHandler;

impl client::Handler for TunnelClientHandler {
    type Error = russh::Error;

    // Matches DBeaver's default SSH behavior (host keys accepted without interactive prompt).
    async fn check_server_key(
        &mut self,
        _server_public_key: &russh::keys::PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }
}

/// An active per-call SSH tunnel forwarding `127.0.0.1:<local_port>` through 1..N SSH hops
/// to the target database endpoint. Automatically cleans up on `close()` or `Drop`.
pub struct SshTunnel {
    local_port: u16,
    shutdown_tx: watch::Sender<bool>,
    accept_task: tokio::task::JoinHandle<()>,
    handles: Vec<Arc<Handle<TunnelClientHandler>>>,
}

impl SshTunnel {
    pub fn local_port(&self) -> u16 {
        self.local_port
    }

    /// Open a chained SSH tunnel and bind a local `127.0.0.1:0` forwarder to `(dest_host, dest_port)`.
    pub async fn open(
        settings: &SshSettings,
        dest_host: &str,
        dest_port: u16,
        hop_timeout: Duration,
        deadline: Instant,
    ) -> Result<Self, SshError> {
        if settings.hops.is_empty() {
            return Err(SshError::EmptyHops);
        }

        let mut handles: Vec<Arc<Handle<TunnelClientHandler>>> =
            Vec::with_capacity(settings.hops.len());

        for (idx, hop) in settings.hops.iter().enumerate() {
            let hop_num = idx + 1;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                disconnect_all(&handles).await;
                return Err(SshError::Timeout { hop: hop_num });
            }
            let step_timeout = remaining.min(hop_timeout);

            let ssh_config = Arc::new(build_client_config());

            let connect_res = if idx == 0 {
                tokio::time::timeout(
                    step_timeout,
                    client::connect(ssh_config, (hop.host.as_str(), hop.port), TunnelClientHandler),
                )
                .await
            } else {
                let prev = Arc::clone(&handles[idx - 1]);
                let next_host = hop.host.clone();
                let next_port = u32::from(hop.port);
                tokio::time::timeout(step_timeout, async move {
                    let channel = prev
                        .channel_open_direct_tcpip(next_host, next_port, "127.0.0.1", 0)
                        .await?;
                    let stream = channel.into_stream();
                    client::connect_stream(ssh_config, stream, TunnelClientHandler).await
                })
                .await
            };

            let mut handle = match connect_res {
                Ok(Ok(h)) => h,
                Ok(Err(_)) => {
                    disconnect_all(&handles).await;
                    return Err(if idx == 0 {
                        SshError::Connect { hop: hop_num }
                    } else {
                        SshError::Forwarding { hop: hop_num }
                    });
                }
                Err(_) => {
                    disconnect_all(&handles).await;
                    return Err(SshError::Timeout { hop: hop_num });
                }
            };

            let auth_remaining = deadline.saturating_duration_since(Instant::now());
            if auth_remaining.is_zero() {
                let _ = handle
                    .disconnect(Disconnect::ByApplication, "", "en")
                    .await;
                disconnect_all(&handles).await;
                return Err(SshError::Timeout { hop: hop_num });
            }
            let auth_timeout = auth_remaining.min(hop_timeout);

            let auth_res =
                tokio::time::timeout(auth_timeout, authenticate_hop(&mut handle, hop, hop_num))
                    .await;
            match auth_res {
                Ok(Ok(())) => handles.push(Arc::new(handle)),
                Ok(Err(e)) => {
                    let _ = handle
                        .disconnect(Disconnect::ByApplication, "", "en")
                        .await;
                    disconnect_all(&handles).await;
                    return Err(e);
                }
                Err(_) => {
                    let _ = handle
                        .disconnect(Disconnect::ByApplication, "", "en")
                        .await;
                    disconnect_all(&handles).await;
                    return Err(SshError::Timeout { hop: hop_num });
                }
            }
        }

        // Bind strictly on loopback 127.0.0.1 with an ephemeral OS port.
        let listener = TcpListener::bind(("127.0.0.1", 0))
            .await
            .map_err(|_| SshError::LocalBind)?;
        let local_port = listener
            .local_addr()
            .map_err(|_| SshError::LocalBind)?
            .port();

        let final_handle = Arc::clone(handles.last().expect("at least one hop"));
        let target_host = dest_host.to_string();
        let target_port = u32::from(dest_port);

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

        let accept_task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown_rx.changed() => {
                        if changed.is_err() || *shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut local_stream, peer_addr)) = accepted else {
                            break;
                        };
                        let handle = Arc::clone(&final_handle);
                        let host = target_host.clone();
                        let mut conn_shutdown = shutdown_rx.clone();
                        tokio::spawn(async move {
                            let Ok(channel) = handle
                                .channel_open_direct_tcpip(
                                    host,
                                    target_port,
                                    "127.0.0.1",
                                    u32::from(peer_addr.port()),
                                )
                                .await
                            else {
                                return;
                            };
                            let mut ssh_stream = channel.into_stream();
                            tokio::select! {
                                _ = tokio::io::copy_bidirectional(&mut local_stream, &mut ssh_stream) => {}
                                _ = conn_shutdown.changed() => {}
                            }
                        });
                    }
                }
            }
        });

        Ok(Self {
            local_port,
            shutdown_tx,
            accept_task,
            handles,
        })
    }

    /// Gracefully close the local listener and disconnect all SSH hops in reverse order.
    pub async fn close(mut self) {
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
        let handles = std::mem::take(&mut self.handles);
        disconnect_all(&handles).await;
    }
}

impl Drop for SshTunnel {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        self.accept_task.abort();
    }
}

fn build_client_config() -> client::Config {
    let mut cfg = client::Config {
        keepalive_interval: Some(Duration::from_secs(10)),
        keepalive_max: 2,
        ..Default::default()
    };
    cfg.preferred = Preferred::default();
    cfg
}

async fn disconnect_all(handles: &[Arc<Handle<TunnelClientHandler>>]) {
    for h in handles.iter().rev() {
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            h.disconnect(Disconnect::ByApplication, "", "en"),
        )
        .await;
    }
}

async fn authenticate_hop(
    handle: &mut Handle<TunnelClientHandler>,
    hop: &SshHop,
    hop_num: usize,
) -> Result<(), SshError> {
    match &hop.auth {
        SshAuth::Password(Some(password)) => {
            // 1. Standard password auth
            let res = handle
                .authenticate_password(&hop.user, password)
                .await
                .map_err(|_| SshError::Authentication { hop: hop_num })?;
            if res.success() {
                return Ok(());
            }

            // 2. Fallback: keyboard-interactive answered with the same password (common on PAM/sshd)
            let kb = handle
                .authenticate_keyboard_interactive_start(&hop.user, None)
                .await
                .map_err(|_| SshError::Authentication { hop: hop_num })?;
            if handle_keyboard_interactive(handle, kb, password).await? {
                return Ok(());
            }

            Err(SshError::Authentication { hop: hop_num })
        }
        SshAuth::Password(None) => Err(SshError::Authentication { hop: hop_num }),
        SshAuth::PublicKey {
            key_path,
            key_value,
            passphrase,
        } => {
            let key = load_private_key(key_path.as_deref(), key_value.as_deref(), passphrase.as_deref(), hop_num)?;
            let rsa_hash = negotiate_rsa_hash(handle, &key).await;
            let key_with_alg = PrivateKeyWithHashAlg::new(Arc::new(key), rsa_hash);
            let res = handle
                .authenticate_publickey(&hop.user, key_with_alg)
                .await
                .map_err(|_| SshError::Authentication { hop: hop_num })?;
            if res.success() {
                Ok(())
            } else {
                Err(SshError::Authentication { hop: hop_num })
            }
        }
        SshAuth::Agent => authenticate_via_agent(handle, &hop.user, hop_num).await,
    }
}

async fn handle_keyboard_interactive(
    handle: &mut Handle<TunnelClientHandler>,
    mut resp: KeyboardInteractiveAuthResponse,
    password: &str,
) -> Result<bool, SshError> {
    for _ in 0..5 {
        match resp {
            KeyboardInteractiveAuthResponse::Success => return Ok(true),
            KeyboardInteractiveAuthResponse::Failure { .. } => return Ok(false),
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let answers: Vec<String> = prompts
                    .iter()
                    .map(|_| password.to_string())
                    .collect();
                resp = handle
                    .authenticate_keyboard_interactive_respond(answers)
                    .await
                    .map_err(|_| SshError::Authentication { hop: 1 })?;
            }
        }
    }
    Ok(false)
}

fn load_private_key(
    key_path: Option<&Path>,
    key_value: Option<&str>,
    passphrase: Option<&str>,
    hop_num: usize,
) -> Result<PrivateKey, SshError> {
    let pass_opt = passphrase.filter(|p| !p.is_empty());

    if let Some(inline) = key_value.map(str::trim).filter(|s| !s.is_empty()) {
        return decode_secret_key(inline, pass_opt)
            .or_else(|_| decode_secret_key(inline, passphrase))
            .map_err(|_| SshError::PrivateKey { hop: hop_num });
    }

    let path = key_path.ok_or(SshError::PrivateKey { hop: hop_num })?;
    load_secret_key(path, pass_opt)
        .or_else(|_| load_secret_key(path, passphrase))
        .map_err(|_| SshError::PrivateKey { hop: hop_num })
}

async fn negotiate_rsa_hash(
    handle: &Handle<TunnelClientHandler>,
    key: &PrivateKey,
) -> Option<HashAlg> {
    if !key.algorithm().is_rsa() {
        return None;
    }
    handle
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten()
        .or(Some(HashAlg::Sha256))
}

async fn authenticate_via_agent(
    handle: &mut Handle<TunnelClientHandler>,
    user: &str,
    hop_num: usize,
) -> Result<(), SshError> {
    let rsa_hash = handle
        .best_supported_rsa_hash()
        .await
        .ok()
        .flatten()
        .flatten()
        .or(Some(HashAlg::Sha256));

    #[cfg(unix)]
    {
        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK") {
            if !sock.trim().is_empty() {
                if let Ok(mut client) = AgentClient::connect_uds(sock).await {
                    if try_agent_identities(handle, &mut client, user, rsa_hash).await {
                        return Ok(());
                    }
                }
            }
        }
        Err(SshError::Agent { hop: hop_num })
    }

    #[cfg(windows)]
    {
        if let Ok(sock) = std::env::var("SSH_AUTH_SOCK") {
            let trimmed = sock.trim();
            if !trimmed.is_empty() {
                if let Ok(mut client) = AgentClient::connect_named_pipe(trimmed).await {
                    if try_agent_identities(handle, &mut client, user, rsa_hash).await {
                        return Ok(());
                    }
                }
            }
        }
        if let Ok(mut client) =
            AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await
        {
            if try_agent_identities(handle, &mut client, user, rsa_hash).await {
                return Ok(());
            }
        }
        if let Ok(mut client) = AgentClient::connect_pageant().await {
            if try_agent_identities(handle, &mut client, user, rsa_hash).await {
                return Ok(());
            }
        }
        Err(SshError::Agent { hop: hop_num })
    }
}

async fn try_agent_identities<S>(
    handle: &mut Handle<TunnelClientHandler>,
    agent: &mut AgentClient<S>,
    user: &str,
    rsa_hash: Option<HashAlg>,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let Ok(identities) = agent.request_identities().await else {
        return false;
    };

    for identity in identities {
        let auth_res: Result<AuthResult, _> = match identity {
            AgentIdentity::PublicKey { key, .. } => {
                let hash = if key.algorithm().is_rsa() {
                    rsa_hash
                } else {
                    None
                };
                handle
                    .authenticate_publickey_with(user, key, hash, agent)
                    .await
            }
            AgentIdentity::Certificate { certificate, .. } => {
                let hash = if certificate.algorithm().is_rsa() {
                    rsa_hash
                } else {
                    None
                };
                handle
                    .authenticate_certificate_with(user, certificate, hash, agent)
                    .await
            }
        };
        if matches!(auth_res, Ok(r) if r.success()) {
            return true;
        }
    }

    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ssh_debug_never_leaks_hosts_users_or_secrets() {
        let settings = SshSettings {
            hops: vec![
                SshHop {
                    host: "jump1.secret.internal".to_string(),
                    port: 2222,
                    user: "ops_jump".to_string(),
                    auth: SshAuth::Password(Some("JumpSecret!1".to_string())),
                },
                SshHop {
                    host: "bastion.secret.internal".to_string(),
                    port: 22,
                    user: "ops_final".to_string(),
                    auth: SshAuth::PublicKey {
                        key_path: Some(PathBuf::from(r"C:\Users\Secret\.ssh\id_ed25519")),
                        key_value: Some("-----BEGIN OPENSSH PRIVATE KEY-----".to_string()),
                        passphrase: Some("KeyPassphrase!99".to_string()),
                    },
                },
            ],
            remote_host: Some("10.99.88.77".to_string()),
            remote_port: Some(5432),
        };

        let dbg = format!("{settings:?} {:?}", settings.hops);
        for forbidden in [
            "jump1.secret.internal",
            "2222",
            "ops_jump",
            "JumpSecret!1",
            "bastion.secret.internal",
            "ops_final",
            "id_ed25519",
            "OPENSSH PRIVATE KEY",
            "KeyPassphrase!99",
            "10.99.88.77",
            "5432",
        ] {
            assert!(!dbg.contains(forbidden), "SSH Debug leaked '{forbidden}': {dbg}");
        }
    }

    #[test]
    fn detects_encrypted_key_headers() {
        assert!(is_key_content_encrypted(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\nabc\n-----END ENCRYPTED PRIVATE KEY-----"
        ));
        assert!(is_key_content_encrypted(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n-----END RSA PRIVATE KEY-----"
        ));
        assert!(is_key_content_encrypted(
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: aes256-cbc\n"
        ));
        assert!(!is_key_content_encrypted(
            "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\n"
        ));
    }
}
