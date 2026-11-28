// Telnet Honeypot

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{Credentials, HoneyEvent, HoneypotState};

pub async fn run_telnet_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("Telnet honeypot listening on {}", addr);

    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Ok(Ok((mut stream, addr))) => {
                let state = state.clone();
                let peer_ip = addr.ip().to_string();

                tokio::spawn(async move {
                    let (mut rd, mut wr) = stream.split();
                    let _ = wr.write_all(b"\r\nUbuntu 22.04 LTS\r\nlogin: ").await;

                    let mut reader = BufReader::new(&mut rd);
                    let mut line = String::new();
                    let mut username = String::new();
                    let mut password_prompted = false;

                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let trimmed = line.trim_end_matches(['\r', '\n']);

                        if !password_prompted && !trimmed.is_empty() {
                            username = trimmed.to_string();
                            state.record_event(HoneyEvent {
                                id: uuid::Uuid::new_v4().to_string(),
                                timestamp: chrono::Utc::now(),
                                protocol: "TELNET".to_string(),
                                source_ip: peer_ip.clone(),
                                source_port: addr.port(),
                                destination_port: port,
                                method: Some("username".to_string()),
                                path: Some(username.clone()),
                                headers: HashMap::new(),
                                body: None,
                                credentials: Some(Credentials {
                                    username: Some(username.clone()),
                                    password: None,
                                    auth_type: "telnet_username".to_string(),
                                }),
                                raw_data: None,
                            });
                            let _ = wr.write_all(b"Password: ").await;
                            password_prompted = true;
                        } else if password_prompted {
                            let password = trimmed.to_string();
                            state.record_event(HoneyEvent {
                                id: uuid::Uuid::new_v4().to_string(),
                                timestamp: chrono::Utc::now(),
                                protocol: "TELNET".to_string(),
                                source_ip: peer_ip.clone(),
                                source_port: addr.port(),
                                destination_port: port,
                                method: Some("password".to_string()),
                                path: None,
                                headers: HashMap::new(),
                                body: None,
                                credentials: Some(Credentials {
                                    username: Some(username.clone()),
                                    password: Some(password),
                                    auth_type: "telnet_password".to_string(),
                                }),
                                raw_data: None,
                            });
                            let _ = wr.write_all(b"\r\nLogin incorrect\r\nlogin: ").await;
                            password_prompted = false;
                        }
                        line.clear();
                    }
                });
            }
            Ok(Err(e)) => error!("Telnet accept error: {}", e),
            Err(_) => continue,
        }
    }
}
