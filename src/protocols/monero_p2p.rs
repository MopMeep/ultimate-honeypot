// Monero P2P Honeypot (port 18080)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{HoneyEvent, HoneypotState};

pub async fn run_monero_p2p_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("Monero P2P honeypot listening on {}", addr);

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
                            protocol: "MONERO_P2P".to_string(),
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

                        // Monero uses LEVIN protocol - respond with handshake
                        if data.len() >= 33 {
                            let _ = stream.write_all(&build_levin_handshake()).await;
                        }
                    }
                });
            }
            Ok(Err(e)) => error!("Monero P2P accept error: {}", e),
            Err(_) => continue,
        }
    }
}

fn build_levin_handshake() -> Vec<u8> {
    // Minimal LEVIN protocol handshake response
    let mut pkt = Vec::new();
    // LEVIN signature
    pkt.extend_from_slice(b"LEVIN");
    // Command (0 = handshake)
    pkt.extend_from_slice(&0u32.to_le_bytes());
    // Payload size
    pkt.extend_from_slice(&64u32.to_le_bytes());
    // Flags
    pkt.extend_from_slice(&0u32.to_le_bytes());
    // Protocol version
    pkt.extend_from_slice(&1u32.to_le_bytes());
    // Network ID (mainnet)
    pkt.extend_from_slice(&[0x12, 0x34, 0x56, 0x78]);
    // Peer ID
    pkt.extend_from_slice(&[0u8; 8]);
    // Timestamp
    pkt.extend_from_slice(&chrono::Utc::now().timestamp().to_le_bytes());
    // Padding
    pkt.extend_from_slice(&[0u8; 28]);

    pkt
}
