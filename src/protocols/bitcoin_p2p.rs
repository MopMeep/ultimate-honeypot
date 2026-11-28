// Bitcoin P2P Honeypot (port 8333)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{HoneyEvent, HoneypotState};

pub async fn run_bitcoin_p2p_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("Bitcoin P2P honeypot listening on {}", addr);

    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Ok(Ok((mut stream, addr))) => {
                let state = state.clone();
                let peer_ip = addr.ip().to_string();

                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }

                        let data = &buf[..n];

                        state.record_event(HoneyEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now(),
                            protocol: "BITCOIN_P2P".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some("p2p_message".to_string()),
                            path: None,
                            headers: HashMap::new(),
                            body: None,
                            credentials: None,
                            raw_data: Some(hex::encode(data)),
                        });

                        // Respond with a basic VERSION message (simplified)
                        if data.len() >= 24 && &data[0..4] == b"\xf9\xbe\xb4\xd9" {
                            // Magic bytes for mainnet - send minimal response
                            let _ = stream.write_all(&build_version_response()).await;
                        }
                    }
                });
            }
            Ok(Err(e)) => error!("Bitcoin P2P accept error: {}", e),
            Err(_) => continue,
        }
    }
}

fn build_version_response() -> Vec<u8> {
    // Minimal Bitcoin VERSION message response
    let mut pkt = Vec::new();
    // Magic bytes (mainnet)
    pkt.extend_from_slice(b"\xf9\xbe\xb4\xd9");
    // Command: "version" + padding
    pkt.extend_from_slice(b"version");
    pkt.extend_from_slice(&[0u8; 5]);
    // Payload length (placeholder)
    pkt.extend_from_slice(&[0x78, 0x00, 0x00, 0x00]);
    // Checksum (placeholder)
    pkt.extend_from_slice(&[0u8; 4]);

    // Version payload (simplified)
    pkt.extend_from_slice(&70015i32.to_le_bytes()); // version
    pkt.extend_from_slice(&1u64.to_le_bytes()); // services
    pkt.extend_from_slice(&chrono::Utc::now().timestamp().to_le_bytes()); // timestamp
                                                                          // addr_recv
    pkt.extend_from_slice(&1u64.to_le_bytes()); // services
    pkt.extend_from_slice(&[0u8; 12]); // IPv4 prefix
    pkt.extend_from_slice(&[127, 0, 0, 1]); // IP
    pkt.extend_from_slice(&8333u16.to_be_bytes()); // port
                                                   // addr_from
    pkt.extend_from_slice(&1u64.to_le_bytes());
    pkt.extend_from_slice(&[0u8; 12]);
    pkt.extend_from_slice(&[127, 0, 0, 1]);
    pkt.extend_from_slice(&8333u16.to_be_bytes());
    pkt.extend_from_slice(&1u64.to_le_bytes()); // nonce
                                                // user_agent
    pkt.push(0x0f); // length
    pkt.extend_from_slice(b"/Satoshi:25.0.0/");
    pkt.extend_from_slice(&800000i32.to_le_bytes()); // start_height
    pkt.push(0x01); // relay

    pkt
}
