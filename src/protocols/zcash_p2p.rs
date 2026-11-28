// Zcash P2P Honeypot (port 8233)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{HoneyEvent, HoneypotState};

pub async fn run_zcash_p2p_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("Zcash P2P honeypot listening on {}", addr);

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
                            protocol: "ZCASH_P2P".to_string(),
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

                        // Zcash uses same message format as Bitcoin but different magic bytes
                        // Mainnet magic: 0xF9 0xBE 0xB4 0xD9 (same as Bitcoin)
                        // Testnet: 0x0B 0x11 0x09 0x07
                        if data.len() >= 24
                            && (data[0..4] == [0xF9, 0xBE, 0xB4, 0xD9]
                                || data[0..4] == [0x0B, 0x11, 0x09, 0x07])
                        {
                            let _ = stream.write_all(&build_zcash_version()).await;
                        }
                    }
                });
            }
            Ok(Err(e)) => error!("Zcash P2P accept error: {}", e),
            Err(_) => continue,
        }
    }
}

fn build_zcash_version() -> Vec<u8> {
    // Zcash VERSION message (similar to Bitcoin but with different version)
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0xF9, 0xBE, 0xB4, 0xD9]); // mainnet magic
    pkt.extend_from_slice(b"version");
    pkt.extend_from_slice(&[0u8; 5]);
    pkt.extend_from_slice(&[0x78, 0x00, 0x00, 0x00]); // length
    pkt.extend_from_slice(&[0u8; 4]); // checksum

    pkt.extend_from_slice(&70015i32.to_le_bytes()); // version
    pkt.extend_from_slice(&1u64.to_le_bytes()); // services
    pkt.extend_from_slice(&chrono::Utc::now().timestamp().to_le_bytes());
    pkt.extend_from_slice(&1u64.to_le_bytes());
    pkt.extend_from_slice(&[0u8; 12]);
    pkt.extend_from_slice(&[127, 0, 0, 1]);
    pkt.extend_from_slice(&8233u16.to_be_bytes());
    pkt.extend_from_slice(&1u64.to_le_bytes());
    pkt.extend_from_slice(&[0u8; 12]);
    pkt.extend_from_slice(&[127, 0, 0, 1]);
    pkt.extend_from_slice(&8233u16.to_be_bytes());
    pkt.extend_from_slice(&1u64.to_le_bytes());
    pkt.push(0x14); // user agent length
    pkt.extend_from_slice(b"/Zcash:5.6.0/");
    pkt.extend_from_slice(&2000000i32.to_le_bytes()); // start_height
    pkt.push(0x01); // relay

    pkt
}
