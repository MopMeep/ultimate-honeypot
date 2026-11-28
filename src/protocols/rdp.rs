// RDP Honeypot (port 3389)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{HoneyEvent, HoneypotState};

pub async fn run_rdp_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("RDP honeypot listening on {}", addr);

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

                        state.record_event(HoneyEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now(),
                            protocol: "RDP".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some("rdp_connect".to_string()),
                            path: None,
                            headers: HashMap::new(),
                            body: None,
                            credentials: None,
                            raw_data: Some(hex::encode(&buf[..n])),
                        });

                        // Respond with X.224 Connection Confirm (RDP)
                        let _ = stream.write_all(&build_rdp_response()).await;
                        // Small delay to simulate server processing, then keep connection open briefly
                        let _ = tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                    }
                });
            }
            Ok(Err(e)) => error!("RDP accept error: {}", e),
            Err(_) => continue,
        }
    }
}

fn build_rdp_response() -> Vec<u8> {
    // X.224 Connection Confirm PDU (TPKT header + X.224 + RDP Negotiation response)
    let mut pkt = Vec::new();
    // TPKT header
    pkt.push(0x03); // Version
    pkt.push(0x00); // Reserved
    pkt.extend_from_slice(&[(pkt.len() + 17) as u8]); // Length placeholder (will fix below)

    // X.224 Connection Confirm
    pkt.push(0x02); // X.224 Connection Confirm type
    pkt.push(0x00); // DST-REF = 0
    pkt.push(0x00); // SRC-REF = 0
    pkt.push(0x00); // Class/options
    pkt.push(0x00); // Type = data

    // RDP Negotiation Response
    pkt.push(0x00); // Type = RDP_NEG_RSP
    pkt.push(0x00); // Flags
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // Length
    pkt.extend_from_slice(&[0x00, 0x00]); // Result = 0 (success)
    pkt.extend_from_slice(&[0x00, 0x00]); // Selected protocol = 0 (RDP)

    // Fix TPKT length
    let total_len = pkt.len();
    pkt[2] = (total_len >> 8) as u8;
    pkt[3] = (total_len & 0xFF) as u8;

    pkt
}
