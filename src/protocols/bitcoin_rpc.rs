// Bitcoin JSON-RPC Honeypot (port 8332)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{Credentials, HoneyEvent, HoneypotState};

pub async fn run_bitcoin_rpc_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("Bitcoin RPC honeypot listening on {}", addr);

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

                    // Bitcoin RPC uses HTTP Basic Auth
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let trimmed = line.trim_end_matches(['\r', '\n']);
                        if trimmed.is_empty() {
                            // End of headers - respond
                            let body = r#"{"result":null,"error":{"code":-32601,"message":"Method not found"},"id":null}"#;
                            let response = format!(
                                "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"jsonrpc\"\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{}",
                                body.len(),
                                body
                            );
                            let _ = wr.write_all(response.as_bytes()).await;
                            break;
                        }

                        if trimmed.to_lowercase().starts_with("authorization: basic ") {
                            let auth = trimmed[21..].to_string();
                            state.record_event(HoneyEvent {
                                id: uuid::Uuid::new_v4().to_string(),
                                timestamp: chrono::Utc::now(),
                                protocol: "BITCOIN_RPC".to_string(),
                                source_ip: peer_ip.clone(),
                                source_port: addr.port(),
                                destination_port: port,
                                method: Some("jsonrpc".to_string()),
                                path: Some("/".to_string()),
                                headers: HashMap::new(),
                                body: None,
                                credentials: Some(Credentials {
                                    username: Some("rpcuser".to_string()),
                                    password: Some(auth),
                                    auth_type: "bitcoin_rpc_basic".to_string(),
                                }),
                                raw_data: None,
                            });
                        }
                        line.clear();
                    }
                });
            }
            Ok(Err(e)) => error!("Bitcoin RPC accept error: {}", e),
            Err(_) => continue,
        }
    }
}
