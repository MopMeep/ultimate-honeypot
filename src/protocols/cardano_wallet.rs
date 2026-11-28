// Cardano Wallet RPC Honeypot (port 8090)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{Credentials, HoneyEvent, HoneypotState};

pub async fn run_cardano_wallet_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("Cardano Wallet RPC honeypot listening on {}", addr);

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
                    let mut reader = BufReader::new(&mut rd);
                    let mut line = String::new();
                    let mut path = String::new();
                    let mut content_length = 0;
                    let mut auth_header = String::new();

                    // Read HTTP request line
                    if reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let parts: Vec<&str> = line.split_whitespace().collect();
                        if parts.len() >= 2 {
                            path = parts[1].to_string();
                        }
                    }

                    // Read headers
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let trimmed = line.trim_end_matches(['\r', '\n']);
                        if trimmed.is_empty() {
                            break;
                        }
                        let lower = trimmed.to_lowercase();
                        if let Some(stripped) = lower.strip_prefix("content-length:") {
                            content_length = stripped.trim().parse().unwrap_or(0);
                        }
                        if lower.strip_prefix("authorization:").is_some() {
                            auth_header = trimmed[14..].trim().to_string();
                        }
                        line.clear();
                    }

                    // Read body
                    let mut body = String::new();
                    if content_length > 0 {
                        let mut body_buf = vec![0u8; content_length];
                        let _ = reader.read_exact(&mut body_buf).await;
                        body = String::from_utf8_lossy(&body_buf).to_string();
                    }

                    state.record_event(HoneyEvent {
                        id: uuid::Uuid::new_v4().to_string(),
                        timestamp: chrono::Utc::now(),
                        protocol: "CARDANO_WALLET".to_string(),
                        source_ip: peer_ip.clone(),
                        source_port: addr.port(),
                        destination_port: port,
                        method: Some("http".to_string()),
                        path: Some(path),
                        headers: HashMap::new(),
                        body: Some(body),
                        credentials: if !auth_header.is_empty() {
                            Some(Credentials {
                                username: Some("cardano".to_string()),
                                password: Some(auth_header),
                                auth_type: "cardano_wallet_auth".to_string(),
                            })
                        } else {
                            None
                        },
                        raw_data: None,
                    });

                    // Respond with Cardano wallet API error
                    let resp = r#"{"code":"NotFound","message":"endpoint not found"}"#;
                    let response = format!(
                        "HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: {}\r\nServer: cardano-wallet/2023.7.18\r\n\r\n{}",
                        resp.len(),
                        resp
                    );
                    let _ = wr.write_all(response.as_bytes()).await;
                });
            }
            Ok(Err(e)) => error!("Cardano Wallet accept error: {}", e),
            Err(_) => continue,
        }
    }
}
