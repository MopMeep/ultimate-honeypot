// Redis Honeypot

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{Credentials, HoneyEvent, HoneypotState};

pub async fn run_redis_honeypot(bind: String, port: u16, state: Arc<HoneypotState>) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("Redis honeypot listening on {}", addr);

    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Ok(Ok((mut stream, addr))) => {
                let state = state.clone();
                let peer_ip = addr.ip().to_string();

                tokio::spawn(async move {
                    let mut buf = vec![0u8; 1024];
                    while let Ok(n) = stream.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }

                        let cmd = String::from_utf8_lossy(&buf[..n]).trim().to_string();
                        let method = cmd.split_whitespace().next().unwrap_or("").to_string();
                        let is_auth = cmd.starts_with("AUTH ");
                        let auth_pass = if is_auth {
                            Some(cmd[5..].trim().to_string())
                        } else {
                            None
                        };
                        let is_ping = cmd.starts_with("PING");
                        let is_quit = cmd.starts_with("QUIT");

                        state.record_event(HoneyEvent {
                            id: uuid::Uuid::new_v4().to_string(),
                            timestamp: chrono::Utc::now(),
                            protocol: "REDIS".to_string(),
                            source_ip: peer_ip.clone(),
                            source_port: addr.port(),
                            destination_port: port,
                            method: Some(method),
                            path: Some(cmd),
                            headers: HashMap::new(),
                            body: None,
                            credentials: if is_auth {
                                Some(Credentials {
                                    username: None,
                                    password: auth_pass,
                                    auth_type: "redis_auth".to_string(),
                                })
                            } else {
                                None
                            },
                            raw_data: None,
                        });

                        let response = match () {
                            _ if is_ping => "+PONG\r\n",
                            _ if is_auth => "+OK\r\n",
                            _ if is_quit => {
                                break;
                            }
                            _ => "-ERR unknown command\r\n",
                        };

                        let _ = stream.write_all(response.as_bytes()).await;
                    }
                });
            }
            Ok(Err(e)) => error!("Redis accept error: {}", e),
            Err(_) => continue,
        }
    }
}
