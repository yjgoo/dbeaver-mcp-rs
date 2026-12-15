use std::sync::Arc;
use std::time::{Duration, Instant};

use dbeaver_mcp_rs::ssh::{SshAuth, SshHop, SshSettings, SshTunnel};
use russh::keys::ssh_key::{Algorithm, LineEnding};
use russh::keys::{PrivateKey, PublicKey};
use russh::server::{self, Auth, ChannelOpenHandle, Handler, Msg, Server, Session, VerifiedPublicKey};
use russh::Channel;
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

#[derive(Clone)]
struct MockSshServer {
    expected_user: String,
    expected_password: Option<String>,
    expected_pubkey: Option<PublicKey>,
}

impl Server for MockSshServer {
    type Handler = MockSshHandler;

    fn new_client(&mut self, _: Option<std::net::SocketAddr>) -> Self::Handler {
        MockSshHandler {
            expected_user: self.expected_user.clone(),
            expected_password: self.expected_password.clone(),
            expected_pubkey: self.expected_pubkey.clone(),
        }
    }
}

struct MockSshHandler {
    expected_user: String,
    expected_password: Option<String>,
    expected_pubkey: Option<PublicKey>,
}

impl Handler for MockSshHandler {
    type Error = russh::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        if user == self.expected_user
            && self.expected_password.as_deref() == Some(password)
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        key: VerifiedPublicKey<'_>,
    ) -> Result<Auth, Self::Error> {
        if user == self.expected_user
            && self.expected_pubkey.as_ref().is_some_and(|expected| expected == key.public_key)
        {
            Ok(Auth::Accept)
        } else {
            Ok(Auth::reject())
        }
    }

    async fn channel_open_direct_tcpip(
        &mut self,
        channel: Channel<Msg>,
        host_to_connect: &str,
        port_to_connect: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: ChannelOpenHandle,
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let addr = format!("{host_to_connect}:{port_to_connect}");
        match TcpStream::connect(&addr).await {
            Ok(mut upstream) => {
                let _ = reply.accept().await;
                tokio::spawn(async move {
                    let mut stream = channel.into_stream();
                    let _ = tokio::io::copy_bidirectional(&mut stream, &mut upstream).await;
                });
            }
            Err(_) => {
                let _ = reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            }
        }
        Ok(())
    }
}

async fn start_mock_ssh_server(
    expected_user: &str,
    expected_password: Option<&str>,
    expected_pubkey: Option<PublicKey>,
) -> u16 {
    let host_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let config = Arc::new(server::Config {
        keys: vec![host_key],
        auth_rejection_time: Duration::from_millis(20),
        auth_rejection_time_initial: Some(Duration::from_millis(0)),
        ..Default::default()
    });

    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();

    let mut srv = MockSshServer {
        expected_user: expected_user.to_string(),
        expected_password: expected_password.map(ToOwned::to_owned),
        expected_pubkey,
    };

    tokio::spawn(async move {
        let _ = srv.run_on_socket(config, &listener).await;
    });

    port
}

async fn start_echo_server() -> u16 {
    let listener = TcpListener::bind(("127.0.0.1", 0)).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        while let Ok((mut sock, _)) = listener.accept().await {
            tokio::spawn(async move {
                let mut buf = [0u8; 1024];
                while let Ok(n) = sock.read(&mut buf).await {
                    if n == 0 {
                        break;
                    }
                    if sock.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            });
        }
    });
    port
}

async fn round_trip_through_port(local_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut stream = TcpStream::connect(("127.0.0.1", local_port)).await.unwrap();
    stream.write_all(payload).await.unwrap();
    let mut buf = vec![0u8; payload.len()];
    stream.read_exact(&mut buf).await.unwrap();
    buf
}

#[tokio::test]
async fn single_hop_password_tunnel_forwards_traffic_and_scrubs_auth_errors() {
    let echo_port = start_echo_server().await;
    let ssh_port = start_mock_ssh_server("ssh_alice", Some("SecretSshPass!42"), None).await;

    let settings = SshSettings {
        hops: vec![SshHop {
            host: "127.0.0.1".to_string(),
            port: ssh_port,
            user: "ssh_alice".to_string(),
            auth: SshAuth::Password(Some("SecretSshPass!42".to_string())),
        }],
        remote_host: None,
        remote_port: None,
    };

    let tunnel = SshTunnel::open(
        &settings,
        "127.0.0.1",
        echo_port,
        Duration::from_secs(5),
        Instant::now() + Duration::from_secs(10),
    )
    .await
    .expect("password SSH tunnel should open");

    let echoed = round_trip_through_port(tunnel.local_port(), b"hello-via-ssh-password").await;
    assert_eq!(echoed, b"hello-via-ssh-password");
    tunnel.close().await;

    // Wrong password must fail with privacy-safe error containing zero host/user/password
    let bad_settings = SshSettings {
        hops: vec![SshHop {
            host: "127.0.0.1".to_string(),
            port: ssh_port,
            user: "ssh_alice".to_string(),
            auth: SshAuth::Password(Some("WrongSecretPass!99".to_string())),
        }],
        remote_host: None,
        remote_port: None,
    };
    let err = SshTunnel::open(
        &bad_settings,
        "127.0.0.1",
        echo_port,
        Duration::from_secs(5),
        Instant::now() + Duration::from_secs(10),
    )
    .await
    .err()
    .expect("wrong password must fail");
    let err_msg = err.to_string();
    assert!(err_msg.contains("SSH hop 1"));
    for secret in ["127.0.0.1", "ssh_alice", "WrongSecretPass!99", "SecretSshPass!42"] {
        assert!(!err_msg.contains(secret), "SSH error leaked '{secret}': {err_msg}");
    }
}

#[tokio::test]
async fn multi_hop_jump_chain_with_encrypted_ed25519_key_and_password() {
    let dir = TempDir::new().unwrap();
    let echo_port = start_echo_server().await;

    // Generate an Ed25519 keypair and save it encrypted with a passphrase to disk
    let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let client_pub = client_key.public_key().clone();
    let encrypted_key = client_key
        .encrypt(&mut rand::rng(), "KeyPassphrase!2026")
        .unwrap();
    let key_path = dir.path().join("id_ed25519_encrypted");
    std::fs::write(
        &key_path,
        encrypted_key.to_openssh(LineEnding::LF).unwrap().as_str(),
    )
    .unwrap();

    // Verify encrypted key detection
    assert!(dbeaver_mcp_rs::ssh::is_key_file_encrypted(&key_path));

    // Hop 1: Ed25519 public key auth; Hop 2: Password auth -> Echo Server
    let hop1_port = start_mock_ssh_server("jump_user", None, Some(client_pub)).await;
    let hop2_port = start_mock_ssh_server("bastion_user", Some("BastionPass!77"), None).await;

    let settings = SshSettings {
        hops: vec![
            SshHop {
                host: "127.0.0.1".to_string(),
                port: hop1_port,
                user: "jump_user".to_string(),
                auth: SshAuth::PublicKey {
                    key_path: Some(key_path),
                    key_value: None,
                    passphrase: Some("KeyPassphrase!2026".to_string()),
                },
            },
            SshHop {
                host: "127.0.0.1".to_string(),
                port: hop2_port,
                user: "bastion_user".to_string(),
                auth: SshAuth::Password(Some("BastionPass!77".to_string())),
            },
        ],
        remote_host: None,
        remote_port: None,
    };

    let tunnel = SshTunnel::open(
        &settings,
        "127.0.0.1",
        echo_port,
        Duration::from_secs(5),
        Instant::now() + Duration::from_secs(15),
    )
    .await
    .expect("2-hop SSH tunnel should open");

    let echoed = round_trip_through_port(tunnel.local_port(), b"hello-via-2-hop-jump-chain").await;
    assert_eq!(echoed, b"hello-via-2-hop-jump-chain");
    tunnel.close().await;
}
