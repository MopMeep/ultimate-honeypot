// SMB Honeypot (port 445)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{HoneyEvent, HoneypotState};

pub async fn run_smb_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("SMB honeypot listening on {}", addr);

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
                            protocol: "SMB".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some("smb_negotiate".to_string()),
                            path: None,
                            headers: HashMap::new(),
                            body: None,
                            credentials: None,
                            raw_data: Some(hex::encode(&buf[..n])),
                        });

                        // Respond with a minimal SMB v1 server response
                        let _ = stream.write_all(&build_smb_response()).await;
                    }
                });
            }
            Ok(Err(e)) => error!("SMB accept error: {}", e),
            Err(_) => continue,
        }
    }
}

fn build_smb_response() -> Vec<u8> {
    // Minimal SMB v1 NEGOTIATE response (Server)
    let mut pkt = Vec::new();
    // SMB header
    pkt.extend_from_slice(b"\xffSMB"); // SMB magic
    pkt.push(0x72); // SMB_COM_NEGOTIATE response
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]); // NTStatus = STATUS_SUCCESS
    pkt.extend_from_slice(&[0x00; 64]); // SecurityFlags + reserved
    pkt.extend_from_slice(&[0x00, 0x00]); // Flags2 (no unicode, no extended security)
    pkt.extend_from_slice(&[0x00; 12]); // PIDHigh, security features, reserved
    pkt.extend_from_slice(&[0x00, 0x00]); // TreeID
    pkt.extend_from_slice(&[0x00, 0x00]); // ProcessID
    pkt.extend_from_slice(&[0x00, 0x00]); // UserID
    pkt.extend_from_slice(&[0x00, 0x00]); // MultiplexID
    pkt.push(0x00); // WordCount

    // ByteCount + dialect strings
    let dialects = b"PC NETWORK PROGRAM 1.0\0LANMAN1.0\0Windows for Workgroups 3.1a\0LM1.2X002\0LANMAN2.1\0NT LM 0.12\0";
    pkt.extend_from_slice(&(dialects.len() as u16).to_le_bytes());
    pkt.extend_from_slice(dialects);

    pkt
}
