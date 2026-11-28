// FTP Honeypot

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{Credentials, HoneyEvent, HoneypotState};

pub async fn run_ftp_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("FTP honeypot listening on {}", addr);

    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Ok(Ok((mut stream, addr))) => {
                let state = state.clone();
                let peer_ip = addr.ip().to_string();

                tokio::spawn(async move {
                    let _ = stream
                        .write_all(b"220 Welcome to FTP Server (Ubuntu 22.04)\r\n")
                        .await;

                    let (rd, mut wr) = stream.split();
                    let mut reader = BufReader::new(rd);
                    let mut line = String::new();

                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let trimmed = line.trim();
                        if trimmed.is_empty() {
                            line.clear();
                            continue;
                        }

                        state.record_event(HoneyEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now(),
                            protocol: "FTP".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some(
                                trimmed.split_whitespace().next().unwrap_or("").to_string(),
                            ),
                            path: Some(trimmed.to_string()),
                            headers: HashMap::new(),
                            body: None,
                            credentials: if trimmed.starts_with("USER ")
                                || trimmed.starts_with("PASS ")
                            {
                                Some(Credentials {
                                    username: trimmed
                                        .strip_prefix("USER ")
                                        .map(|s| s.trim().to_string()),
                                    password: trimmed
                                        .strip_prefix("PASS ")
                                        .map(|s| s.trim().to_string()),
                                    auth_type: "ftp".to_string(),
                                })
                            } else {
                                None
                            },
                            raw_data: None,
                        });

                        let response = match () {
                            _ if trimmed.starts_with("USER ") => "331 Password required\r\n",
                            _ if trimmed.starts_with("PASS ") => "230 Login successful\r\n",
                            _ if trimmed.starts_with("SYST") => "215 UNIX Type: L8\r\n",
                            _ if trimmed.starts_with("FEAT") => "211-Features:\r\n UTF8\r\n211 End\r\n",
                            _ if trimmed.starts_with("PWD") => "257 \"/\" is current directory\r\n",
                            _ if trimmed.starts_with("LIST") => "150 Opening ASCII mode data connection\r\n226 Transfer complete\r\n",
                            _ if trimmed.starts_with("QUIT") => { let _ = wr.write_all(b"221 Goodbye\r\n").await; break; }
                            _ => "500 Unknown command\r\n",
                        };

                        let _ = wr.write_all(response.as_bytes()).await;
                        line.clear();
                    }
                });
            }
            Ok(Err(e)) => error!("FTP accept error: {}", e),
            Err(_) => continue,
        }
    }
}
