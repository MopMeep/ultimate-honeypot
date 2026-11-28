// Ethereum JSON-RPC Honeypot (port 8545)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{HoneyEvent, HoneypotState};

pub async fn run_ethereum_rpc_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("Ethereum JSON-RPC honeypot listening on {}", addr);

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
                    let mut content_length = 0;

                    // Read HTTP headers
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let trimmed = line.trim_end_matches(['\r', '\n']);
                        if trimmed.is_empty() {
                            break;
                        }
                        if trimmed.to_lowercase().starts_with("content-length:") {
                            content_length = trimmed[15..].trim().parse().unwrap_or(0);
                        }
                        line.clear();
                    }

                    // Read JSON-RPC body
                    if content_length > 0 {
                        let mut body_buf = vec![0u8; content_length];
                        let _ = reader.read_exact(&mut body_buf).await;
                        let body = String::from_utf8_lossy(&body_buf).to_string();

                        state.record_event(HoneyEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now(),
                            protocol: "ETHEREUM_RPC".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some("jsonrpc".to_string()),
                            path: Some("/".to_string()),
                            headers: HashMap::new(),
                            body: Some(body.clone()),
                            credentials: None,
                            raw_data: None,
                        });
                    }

                    // Respond with standard Ethereum RPC error
                    let resp = r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32601,"message":"Method not found"}}"#;
                    let response = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                        resp.len(),
                        resp
                    );
                    let _ = wr.write_all(response.as_bytes()).await;
                });
            }
            Ok(Err(e)) => error!("Ethereum RPC accept error: {}", e),
            Err(_) => continue,
        }
    }
}
