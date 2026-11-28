// VNC / RFB Honeypot (port 5900)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{HoneyEvent, HoneypotState};

pub async fn run_vnc_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("VNC honeypot listening on {}", addr);

    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Ok(Ok((mut stream, addr))) => {
                let state = state.clone();
                let peer_ip = addr.ip().to_string();

                tokio::spawn(async move {
                    // RFB server greeting: "RFB 003.008\n"
                    let greeting = b"RFB 003.008\n";
                    let _ = stream.write_all(greeting).await;

                    let mut buf = vec![0u8; 4096];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }

                        let data = &buf[..n];
                        let client_ver = String::from_utf8_lossy(data);

                        state.record_event(HoneyEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now(),
                            protocol: "VNC".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some("rfb_client_version".to_string()),
                            path: Some(client_ver.trim().to_string()),
                            headers: HashMap::new(),
                            body: None,
                            credentials: None,
                            raw_data: Some(hex::encode(data)),
                        });

                        // Respond with security type: 1 (None) - to entice connection
                        let _ = stream.write_all(&[0x01]).await;
                        // Then read client security response
                        let _ = stream.read(&mut buf).await;
                        // Respond with security result: 0 (OK)
                        let _ = stream.write_all(&[0x00, 0x00, 0x00, 0x00]).await;
                    }
                });
            }
            Ok(Err(e)) => error!("VNC accept error: {}", e),
            Err(_) => continue,
        }
    }
}
