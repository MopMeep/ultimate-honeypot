// PostgreSQL Honeypot

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{Credentials, HoneyEvent, HoneypotState};

fn build_postgres_startup() -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.push(b'N');
    pkt.push(b'R');
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x0d]);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x05]);
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x00]);
    pkt
}

fn build_postgres_error() -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.push(b'E');
    pkt.extend_from_slice(&[0x00, 0x00, 0x00, 0x30]);
    pkt.push(b'S');
    pkt.extend_from_slice(b"FATAL\0");
    pkt.push(b'C');
    pkt.extend_from_slice(b"28P01\0");
    pkt.push(b'M');
    pkt.extend_from_slice(b"password authentication failed\0");
    pkt.push(0x00);
    pkt
}

pub async fn run_postgres_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("PostgreSQL honeypot listening on {}", addr);

    loop {
        let startup = build_postgres_startup();
        if state.shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Ok(Ok((mut stream, addr))) => {
                let state = state.clone();
                let peer_ip = addr.ip().to_string();

                tokio::spawn(async move {
                    let _ = stream.write_all(&startup).await;

                    let mut buf = vec![0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }

                        state.record_event(HoneyEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now(),
                            protocol: "POSTGRES".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some("packet".to_string()),
                            path: None,
                            headers: HashMap::new(),
                            body: None,
                            credentials: if n > 0 && buf[0] == b'p' {
                                Some(Credentials {
                                    username: None,
                                    password: Some(String::from_utf8_lossy(&buf[..n]).to_string()),
                                    auth_type: "postgres_password".to_string(),
                                })
                            } else {
                                None
                            },
                            raw_data: Some(hex::encode(&buf[..n])),
                        });

                        let _ = stream.write_all(&build_postgres_error()).await;
                    }
                });
            }
            Ok(Err(e)) => error!("PostgreSQL accept error: {}", e),
            Err(_) => continue,
        }
    }
}
