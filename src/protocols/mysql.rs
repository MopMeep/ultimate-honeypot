// MySQL Honeypot

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{HoneyEvent, HoneypotState};

fn build_mysql_greeting() -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0x0a, 0x00, 0x00, 0x00]);
    pkt.push(0x0a);
    pkt.extend_from_slice(b"8.0.33-0ubuntu0.20.04.2\0");
    pkt.extend_from_slice(&[0x1d, 0x00, 0x00, 0x00]);
    pkt.extend_from_slice(b"abcdefgh");
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x41, 0x80, 0x15, 0x00]);
    pkt.push(0x21);
    pkt.extend_from_slice(&[0x02, 0x00]);
    pkt.extend_from_slice(&[0x0f, 0x80, 0x15, 0x00]);
    pkt.push(0x15);
    pkt.extend_from_slice(&[0x00; 10]);
    pkt.extend_from_slice(b"mysql_native_password\0");
    pkt
}

fn build_mysql_error() -> Vec<u8> {
    let mut pkt = Vec::new();
    pkt.extend_from_slice(&[0x2d, 0x00, 0x00, 0x01]);
    pkt.push(0xff);
    pkt.extend_from_slice(&[0x15, 0x04]);
    pkt.push(b'#');
    pkt.extend_from_slice(b"28000");
    pkt.extend_from_slice(b"Access denied for user");
    pkt
}

pub async fn run_mysql_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("MySQL honeypot listening on {}", addr);

    loop {
        let greeting = build_mysql_greeting();
        if state.shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Ok(Ok((mut stream, addr))) => {
                let state = state.clone();
                let peer_ip = addr.ip().to_string();

                tokio::spawn(async move {
                    let _ = stream.write_all(&greeting).await;

                    let mut buf = vec![0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }

                        state.record_event(HoneyEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now(),
                            protocol: "MYSQL".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some("packet".to_string()),
                            path: None,
                            headers: HashMap::new(),
                            body: None,
                            credentials: None,
                            raw_data: Some(hex::encode(&buf[..n])),
                        });

                        let _ = stream.write_all(&build_mysql_error()).await;
                    }
                });
            }
            Ok(Err(e)) => error!("MySQL accept error: {}", e),
            Err(_) => continue,
        }
    }
}
