// Ethereum P2P (DevP2P/RLPx) Honeypot (port 30303)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{HoneyEvent, HoneypotState};

pub async fn run_ethereum_p2p_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("Ethereum P2P honeypot listening on {}", addr);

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
                            protocol: "ETHEREUM_P2P".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some("devp2p".to_string()),
                            path: None,
                            headers: HashMap::new(),
                            body: None,
                            credentials: None,
                            raw_data: Some(hex::encode(data)),
                        });

                        // DevP2P handshake starts with auth message (65 bytes secp256k1 pubkey)
                        if data.len() >= 65 {
                            let _ = stream.write_all(&build_auth_ack()).await;
                        }
                    }
                });
            }
            Ok(Err(e)) => error!("Ethereum P2P accept error: {}", e),
            Err(_) => continue,
        }
    }
}

fn build_auth_ack() -> Vec<u8> {
    // Minimal EIP-8 auth response (RLPx handshake)
    let mut pkt = Vec::new();
    // Random ephemeral public key (65 bytes uncompressed)
    pkt.extend_from_slice(&[0x04; 65]);
    // Nonce (32 bytes)
    pkt.extend_from_slice(&[0x42; 32]);
    // Version (4 bytes)
    pkt.extend_from_slice(&5u32.to_be_bytes());
    // Additional data
    pkt
}
