// Microsoft SQL Server (TDS) Honeypot (port 1433)

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};


use crate::state::{HoneypotState, HoneyEvent};

pub async fn run_mssql_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let addr = format!("{}:{}", bind, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("MSSQL honeypot listening on {}", addr);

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
                        if n == 0 { break; }

                        state.record_event(HoneyEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now(),
                            protocol: "MSSQL".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some("tds_login".to_string()),
                            path: None,
                            headers: HashMap::new(),
                            body: None,
                            credentials: None,
                            raw_data: Some(hex::encode(&buf[..n])),
                        });

                        // Respond with TDS Simple Response (LOGINACK + INFO)
                        let _ = stream.write_all(&build_tds_response()).await;
                    }
                });
            }
            Ok(Err(e)) => error!("MSSQL accept error: {}", e),
            Err(_) => continue,
        }
    }
}

fn build_tds_response() -> Vec<u8> {
    // TDS 7.1 LOGINACK response packet
    let mut pkt = Vec::new();
    // TDS header
    pkt.push(0x04);              // Type = TDS7_LOGINACK
    pkt.push(0x01);              // Status = normal
    pkt.extend_from_slice(&[0x00, 0x2d]); // DataLength = 45
    pkt.push(0x00);              // SPID
    pkt.push(0x00);              // SPID
    pkt.push(0x00);              // PacketID
    pkt.push(0x00);              // Window = 0

    // Body: TDS_LOGINACK data
    pkt.extend_from_slice(&[0x00, 0x00]); // Interface version
    pkt.extend_from_slice(&[0x00, 0x00]); // TDS version major
    pkt.extend_from_slice(&[0x00, 0x00]); // TDS version minor
    pkt.extend_from_slice(&[0x00, 0x00]); // Program major
    pkt.extend_from_slice(&[0x00, 0x00]); // Program minor
    pkt.push(0x00);                       // Program build hi
    pkt.push(0x00);                       // Program build lo
    pkt.push(0x00);                       // Major version
    pkt.push(0x00);                       // Minor version
    pkt.push(0x00);                       // Build number
    pkt.push(0x00);                       // Build number
    pkt.extend_from_slice(b"Microsoft SQL Server 2019\0");
    pkt.extend_from_slice(b"RTM\0");

    pkt
}
