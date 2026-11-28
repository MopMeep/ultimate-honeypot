// IMAP Honeypot

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{Credentials, HoneyEvent, HoneypotState};

pub async fn run_imap_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("IMAP honeypot listening on {}", addr);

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
                    let _ = wr.write_all(b"* OK IMAP4rev1 Server Ready\r\n").await;

                    let mut reader = BufReader::new(&mut rd);
                    let mut line = String::new();
                    let mut tag = 1;

                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            line.clear();
                            continue;
                        }

                        state.record_event(HoneyEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now(),
                            protocol: "IMAP".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some(
                                trimmed.split_whitespace().next().unwrap_or("").to_string(),
                            ),
                            path: Some(trimmed.to_string()),
                            headers: HashMap::new(),
                            body: None,
                            credentials: if trimmed.contains("LOGIN") {
                                Some(Credentials {
                                    username: trimmed
                                        .split_whitespace()
                                        .nth(2)
                                        .map(|s| s.to_string()),
                                    password: trimmed
                                        .split_whitespace()
                                        .nth(3)
                                        .map(|s| s.to_string()),
                                    auth_type: "imap_login".to_string(),
                                })
                            } else {
                                None
                            },
                            raw_data: None,
                        });

                        let response = match () {
                            _ if trimmed.contains("CAPABILITY") => {
                                "* CAPABILITY IMAP4rev1 AUTH=PLAIN AUTH=LOGIN\r\n"
                            }
                            _ if trimmed.contains("LOGIN") => "+OK LOGIN completed\r\n",
                            _ if trimmed.contains("LOGOUT") => {
                                let _ = wr
                                    .write_all(b"* BYE IMAP4rev1 Server logging out\r\n")
                                    .await;
                                break;
                            }
                            _ => "+OK Completed\r\n",
                        };

                        let _ = wr
                            .write_all(format!("{} {}\r\n", tag, response).as_bytes())
                            .await;
                        tag += 1;
                        line.clear();
                    }
                });
            }
            Ok(Err(e)) => error!("IMAP accept error: {}", e),
            Err(_) => continue,
        }
    }
}
