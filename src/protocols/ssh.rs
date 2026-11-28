// SSH Honeypot using russh

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use russh::server::{Auth, Config, Handler, Msg, Session};
use russh::Channel;
use russh::ChannelId;
use russh::ChannelMsg;
use russh_keys::key::KeyPair;
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{Credentials, HoneyEvent, HoneypotState};

#[derive(Clone)]
struct SshHandler {
    state: Arc<HoneypotState>,
    port: u16,
    peer_ip: String,
}

// Implement the required From trait for Channel
impl From<(ChannelId, ChannelMsg)> for SshHandler {
    fn from(_: (ChannelId, ChannelMsg)) -> Self {
        unreachable!("This should not be called directly")
    }
}

#[async_trait::async_trait]
impl Handler for SshHandler {
    type Error = anyhow::Error;

    async fn auth_password(&mut self, user: &str, password: &str) -> Result<Auth, Self::Error> {
        self.state.record_event(HoneyEvent {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: chrono::Utc::now(),
            protocol: "SSH".to_string(),
            source_ip: self.peer_ip.clone(),
            source_port: 0,
            destination_port: self.port,
            method: Some("auth_password".to_string()),
            path: None,
            headers: HashMap::new(),
            body: None,
            credentials: Some(Credentials {
                username: Some(user.to_string()),
                password: Some(password.to_string()),
                auth_type: "ssh_password".to_string(),
            }),
            raw_data: None,
        });
        Ok(Auth::Accept)
    }

    async fn auth_publickey(
        &mut self,
        user: &str,
        public_key: &russh_keys::key::PublicKey,
    ) -> Result<Auth, Self::Error> {
        self.state.record_event(HoneyEvent {
            id: uuid::Uuid::new_v4().to_string(),
            timestamp: chrono::Utc::now(),
            protocol: "SSH".to_string(),
            source_ip: self.peer_ip.clone(),
            source_port: 0,
            destination_port: self.port,
            method: Some("auth_publickey".to_string()),
            path: None,
            headers: HashMap::new(),
            body: None,
            credentials: Some(Credentials {
                username: Some(user.to_string()),
                password: Some(format!("ssh_key:{}", public_key.fingerprint())),
                auth_type: "ssh_publickey".to_string(),
            }),
            raw_data: None,
        });
        Ok(Auth::Accept)
    }

    async fn channel_open_session(
        &mut self,
        _channel: Channel<Msg>,
        _session: &mut Session,
    ) -> Result<bool, Self::Error> {
        Ok(true)
    }

    async fn data(
        &mut self,
        _channel: ChannelId,
        data: &[u8],
        _session: &mut Session,
    ) -> Result<(), Self::Error> {
        let cmd = String::from_utf8_lossy(data).trim().to_string();
        if !cmd.is_empty() {
            self.state.record_event(HoneyEvent {
                id: uuid::Uuid::new_v4().to_string(),
                timestamp: chrono::Utc::now(),
                protocol: "SSH".to_string(),
                source_ip: self.peer_ip.clone(),
                source_port: 0,
                destination_port: self.port,
                method: Some("command".to_string()),
                path: Some(cmd),
                headers: HashMap::new(),
                body: None,
                credentials: None,
                raw_data: None,
            });
        }
        Ok(())
    }
}

pub async fn run_ssh_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let config = Arc::new(Config::default());
    let _keypair = KeyPair::generate_ed25519();
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);

    let listener = TcpListener::bind(&addr).await?;
    info!("SSH honeypot listening on {}", addr);

    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Ok(Ok((stream, addr))) => {
                let config = config.clone();
                let state = state.clone();
                let peer_ip = addr.ip().to_string();

                tokio::spawn(async move {
                    let handler = SshHandler {
                        state,
                        port,
                        peer_ip,
                    };
                    let _ = russh::server::run_stream(config, stream, handler).await;
                });
            }
            Ok(Err(e)) => error!("SSH accept error: {}", e),
            Err(_) => continue,
        }
    }
}
