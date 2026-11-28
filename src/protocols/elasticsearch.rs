// Elasticsearch Honeypot (port 9200)

use std::collections::HashMap;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpListener;
use tracing::{error, info};

use crate::state::{Credentials, HoneyEvent, HoneypotState};

pub async fn run_elasticsearch_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let ip: std::net::IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = std::net::SocketAddr::new(ip, port);
    let listener = TcpListener::bind(&addr).await?;
    info!("Elasticsearch honeypot listening on {}", addr);

    loop {
        if state.shutdown.load(Ordering::Relaxed) {
            break Ok(());
        }
        match tokio::time::timeout(Duration::from_millis(200), listener.accept()).await {
            Ok(Ok((mut stream, addr))) => {
                let state = state.clone();
                let peer_ip = addr.ip().to_string();

                tokio::spawn(async move {
                    let (mut rd, mut wr) = stream.split();
                    let mut reader = BufReader::new(&mut rd);
                    let mut line = String::new();
                    let mut seen_request = false;

                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let trimmed = line.trim_end_matches(['\r', '\n']);

                        // Blank line = end of HTTP headers -> respond
                        if trimmed.is_empty() {
                            if seen_request {
                                let body = r#"{
  "name" : "es-honeypot-node",
  "cluster_name" : "elasticsearch",
  "cluster_uuid" : "h0neyp0t-clust3r-uuid",
  "version" : {
    "number" : "7.17.0",
    "build_flavor" : "default",
    "build_type" : "tar",
    "build_hash" : "h0neyp0tbuildhash",
    "build_date" : "2026-01-01T00:00:00.000Z",
    "build_snapshot" : false,
    "lucene_version" : "8.11.1",
    "minimum_wire_compatibility_version" : "6.8.0",
    "minimum_index_compatibility_version" : "6.0.0-beta1"
  },
  "tagline" : "You Know, for Search"
}"#;
                                let response = format!(
                                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nServer: Elasticsearch\r\n\r\n{}",
                                    body.len(),
                                    body
                                );
                                let _ = wr.write_all(response.as_bytes()).await;
                                break;
                            }
                            line.clear();
                            continue;
                        }

                        // Capture the request line
                        if trimmed.contains("HTTP/") {
                            seen_request = true;
                            let first_word =
                                trimmed.split_whitespace().next().unwrap_or("").to_string();
                            let path = trimmed.split_whitespace().nth(1).unwrap_or("").to_string();

                            state.record_event(HoneyEvent {
                                id: uuid::Uuid::new_v4().to_string(),
                                timestamp: chrono::Utc::now(),
                                protocol: "ELASTICSEARCH".to_string(),
                                source_ip: peer_ip.clone(),
                                source_port: addr.port(),
                                destination_port: port,
                                method: Some(first_word),
                                path: Some(path),
                                headers: HashMap::new(),
                                body: None,
                                credentials: if trimmed.contains("elastic")
                                    || trimmed.contains("basic")
                                    || trimmed.contains("Authorization")
                                {
                                    Some(Credentials {
                                        username: Some("elastic".to_string()),
                                        password: Some(trimmed.to_string()),
                                        auth_type: "elasticsearch_basic_auth".to_string(),
                                    })
                                } else {
                                    None
                                },
                                raw_data: None,
                            });
                        }

                        line.clear();
                    }
                });
            }
            Ok(Err(e)) => error!("Elasticsearch accept error: {}", e),
            Err(_) => continue,
        }
    }
}
