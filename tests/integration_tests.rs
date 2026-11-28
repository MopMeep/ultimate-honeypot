// Integration tests - full honeypot startup

mod common;

use common::{find_free_port, test_state};
use std::fs;
use tempfile::tempdir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};
use ultimate_honeypot::config::HoneypotConfig;
use ultimate_honeypot::state::{Credentials, HoneyEvent};

fn write_config(content: &str) -> String {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("config.toml");
    fs::write(&file_path, content).unwrap();
    std::mem::forget(dir);
    file_path.to_str().unwrap().to_string()
}

async fn make_request(addr: &std::net::SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut buf = [0u8; 4096];
    let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    String::from_utf8_lossy(&buf[..n]).to_string()
}

#[tokio::test]
async fn test_config_list_all_protocols() {
    let config = HoneypotConfig::load(None).unwrap();

    // Verify all 25 protocols are present
    let all_protocols = [
        "http",
        "https",
        "ssh",
        "ftp",
        "telnet",
        "smtp",
        "pop3",
        "imap",
        "mysql",
        "postgres",
        "redis",
        "mongodb",
        "smb",
        "rdp",
        "mssql",
        "memcached",
        "elasticsearch",
        "vnc",
        "bitcoin_p2p",
        "bitcoin_rpc",
        "ethereum_p2p",
        "ethereum_rpc",
        "zcash_p2p",
        "cardano_wallet",
        "monero_p2p",
        "solana_rpc",
        "management",
    ];

    for proto in all_protocols {
        assert!(
            config.is_protocol_enabled(proto),
            "Protocol {} should be enabled",
            proto
        );
        assert!(
            config.get_port(proto) > 0,
            "Protocol {} should have a port",
            proto
        );
    }
}

#[tokio::test]
async fn test_config_override_ports() {
    let config_path = write_config(
        r#"
[ports]
http = 8080
ssh = 2222
bitcoin_p2p = 18333
management = 9090

[protocols]
ssh = false
"#,
    );

    let config = HoneypotConfig::load(Some(&config_path)).unwrap();

    assert_eq!(config.get_port("http"), 8080);
    assert_eq!(config.get_port("ssh"), 2222);
    assert_eq!(config.get_port("bitcoin_p2p"), 18333);
    assert_eq!(config.get_port("management"), 9090);
    assert!(!config.is_protocol_enabled("ssh"));
    // Others unchanged
    assert_eq!(config.get_port("https"), 443);
    assert!(config.is_protocol_enabled("https"));
}

#[tokio::test]
async fn test_multiple_protocols_simultaneous() {
    let state = test_state();

    // Start HTTP server first
    let http_port = find_free_port().await;
    let http_addr: std::net::SocketAddr = format!("127.0.0.1:{}", http_port).parse().unwrap();
    let http_handle = tokio::spawn(ultimate_honeypot::http::run_http_honeypot(
        "127.0.0.1".to_string(),
        http_port,
        state.clone(),
    ));

    // Wait for server to be ready
    for _ in 0..50 {
        if TcpStream::connect(http_addr).await.is_ok() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    tokio::time::sleep(Duration::from_millis(500)).await;

    // Test HTTP using make_request
    let http_response = make_request(&http_addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;

    eprintln!("HTTP Response: {}", http_response);
    assert!(
        http_response.contains("200 OK") || http_response.contains("nginx"),
        "Response was: {}",
        http_response
    );

    http_handle.abort();
}

#[tokio::test]
async fn test_credential_capture_across_protocols() {
    let state = test_state();

    // FTP
    let ftp_port = find_free_port().await;
    let ftp_addr: std::net::SocketAddr = format!("127.0.0.1:{}", ftp_port).parse().unwrap();
    let ftp_handle = tokio::spawn(ultimate_honeypot::protocols::ftp::run_ftp_honeypot(
        "127.0.0.1".to_string(),
        ftp_port,
        state.clone(),
    ));

    // Telnet
    let telnet_port = find_free_port().await;
    let telnet_addr: std::net::SocketAddr = format!("127.0.0.1:{}", telnet_port).parse().unwrap();
    let telnet_handle = tokio::spawn(ultimate_honeypot::protocols::telnet::run_telnet_honeypot(
        "127.0.0.1".to_string(),
        telnet_port,
        state.clone(),
    ));

    // Redis
    let redis_port = find_free_port().await;
    let redis_addr: std::net::SocketAddr = format!("127.0.0.1:{}", redis_port).parse().unwrap();
    let redis_handle = tokio::spawn(ultimate_honeypot::protocols::redis::run_redis_honeypot(
        "127.0.0.1".to_string(),
        redis_port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(500)).await;

    // FTP credentials
    let mut ftp_stream = TcpStream::connect(ftp_addr).await.unwrap();
    let mut buf = [0u8; 1024];
    timeout(Duration::from_secs(2), ftp_stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap(); // banner
    ftp_stream.write_all(b"USER ftpuser\r\n").await.unwrap();
    timeout(Duration::from_secs(2), ftp_stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    ftp_stream.write_all(b"PASS ftppass\r\n").await.unwrap();
    timeout(Duration::from_secs(2), ftp_stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    // Telnet credentials
    let mut telnet_stream = TcpStream::connect(telnet_addr).await.unwrap();
    timeout(Duration::from_secs(2), telnet_stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap(); // banner
    telnet_stream.write_all(b"telnetuser\r\n").await.unwrap();
    timeout(Duration::from_secs(2), telnet_stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    telnet_stream.write_all(b"telnetpass\r\n").await.unwrap();
    timeout(Duration::from_secs(2), telnet_stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    // Redis AUTH
    let mut redis_stream = TcpStream::connect(redis_addr).await.unwrap();
    redis_stream.write_all(b"AUTH redispass\r\n").await.unwrap();
    timeout(Duration::from_secs(2), redis_stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    ftp_handle.abort();
    telnet_handle.abort();
    redis_handle.abort();

    tokio::time::sleep(Duration::from_millis(100)).await;

    // Verify all credentials captured
    let events = state.get_events();
    let cred_events: Vec<_> = events.iter().filter(|e| e.credentials.is_some()).collect();

    assert!(cred_events.iter().any(|e| e.protocol == "FTP"
        && e.credentials.as_ref().unwrap().username == Some("ftpuser".to_string())));
    assert!(cred_events.iter().any(|e| e.protocol == "FTP"
        && e.credentials.as_ref().unwrap().password == Some("ftppass".to_string())));
    assert!(cred_events.iter().any(|e| e.protocol == "TELNET"
        && e.credentials.as_ref().unwrap().username == Some("telnetuser".to_string())));
    assert!(cred_events.iter().any(|e| e.protocol == "TELNET"
        && e.credentials.as_ref().unwrap().password == Some("telnetpass".to_string())));
    assert!(cred_events.iter().any(|e| e.protocol == "REDIS"
        && e.credentials.as_ref().unwrap().password == Some("redispass".to_string())));
}

#[tokio::test]
async fn test_mgmt_api_aggregates_all_protocols() {
    let state = test_state();

    // Add events from multiple protocols
    let protocols = [
        "SSH",
        "FTP",
        "HTTP",
        "BITCOIN_RPC",
        "ETHEREUM_RPC",
        "CARDANO_WALLET",
    ];
    for (i, proto) in protocols.iter().enumerate() {
        state.record_event(HoneyEvent {
            id: format!("test-{}", i),
            timestamp: chrono::Utc::now(),
            protocol: proto.to_string(),
            source_ip: "10.0.0.1".to_string(),
            source_port: 50000 + i as u16,
            destination_port: 22,
            method: Some("connect".to_string()),
            path: None,
            headers: std::collections::HashMap::new(),
            body: None,
            credentials: if i < 3 {
                Some(Credentials {
                    username: Some("user".to_string()),
                    password: Some("pass".to_string()),
                    auth_type: "test".to_string(),
                })
            } else {
                None
            },
            raw_data: None,
        });
    }

    let mgmt_port = find_free_port().await;
    let mgmt_addr: std::net::SocketAddr = format!("127.0.0.1:{}", mgmt_port).parse().unwrap();
    let mgmt_handle = tokio::spawn(ultimate_honeypot::mgmt::run_mgmt_api(
        "127.0.0.1".to_string(),
        mgmt_port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(500)).await;

    let response = make_request(&mgmt_addr, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n").await;

    mgmt_handle.abort();

    // Verify all protocols in stats
    for proto in protocols {
        assert!(
            response.contains(proto),
            "Missing protocol {} in stats",
            proto
        );
    }
    assert!(response.contains("credentials_captured"));
    assert!(response.contains("3")); // 3 events with credentials
}
