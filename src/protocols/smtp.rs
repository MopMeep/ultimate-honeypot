// SMTP Honeypot

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{Credentials, HoneyEvent, HoneypotState};

pub async fn run_smtp_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("SMTP honeypot listening on {}", addr);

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
                    let _ = wr
                        .write_all(b"220 mail.company.internal ESMTP Postfix (Ubuntu)\r\n")
                        .await;

                    let mut reader = BufReader::new(&mut rd);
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
                            protocol: "SMTP".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some(
                                trimmed.split_whitespace().next().unwrap_or("").to_string(),
                            ),
                            path: Some(trimmed.to_string()),
                            headers: HashMap::new(),
                            body: None,
                            credentials: if trimmed.starts_with("AUTH ") {
                                Some(Credentials {
                                    username: None,
                                    password: Some(trimmed.to_string()),
                                    auth_type: "smtp_auth".to_string(),
                                })
                            } else {
                                None
                            },
                            raw_data: None,
                        });

                        let response = match () {
                            _ if trimmed.starts_with("EHLO") || trimmed.starts_with("HELO") => "250-mail.company.internal\r\n250-PIPELINING\r\n250-SIZE 10240000\r\n250-AUTH PLAIN LOGIN\r\n250 8BITMIME\r\n",
                            _ if trimmed.starts_with("AUTH PLAIN") => "334 \r\n",
                            _ if trimmed.starts_with("AUTH LOGIN") => "334 VXNlcm5hbWU6\r\n",
                            _ if trimmed.starts_with("MAIL FROM:") => "250 2.1.0 Ok\r\n",
                            _ if trimmed.starts_with("RCPT TO:") => "250 2.1.5 Ok\r\n",
                            _ if trimmed.starts_with("DATA") => "354 End data with <CR><LF>.<CR><LF>\r\n",
                            _ if trimmed == "." => "250 2.0.0 Ok: queued\r\n",
                            _ if trimmed.starts_with("QUIT") => { let _ = wr.write_all(b"221 2.0.0 Bye\r\n").await; break; }
                            _ => "500 5.5.1 Error: bad syntax\r\n",
                        };

                        let _ = wr.write_all(response.as_bytes()).await;
                        line.clear();
                    }
                });
            }
            Ok(Err(e)) => error!("SMTP accept error: {}", e),
            Err(_) => continue,
        }
    }
}
