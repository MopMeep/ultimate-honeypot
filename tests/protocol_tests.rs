// Protocol handler tests

mod common;

use common::{find_free_port, test_state};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};

async fn wait_for_server(addr: &std::net::SocketAddr) {
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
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

// ========== FTP Tests ==========

#[tokio::test]
async fn test_ftp_banner() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(ultimate_honeypot::protocols::ftp::run_ftp_honeypot(
        "127.0.0.1".to_string(),
        port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let response = make_request(&addr, "USER test\r\n").await;
    assert!(response.contains("220 Welcome to FTP Server"));

    handle.abort();
}

#[tokio::test]
async fn test_ftp_user_pass_capture() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(ultimate_honeypot::protocols::ftp::run_ftp_honeypot(
        "127.0.0.1".to_string(),
        port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1024];

    // Read banner
    timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    // Send USER
    stream.write_all(b"USER testuser\r\n").await.unwrap();
    timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    // Send PASS
    stream.write_all(b"PASS secret123\r\n").await.unwrap();
    timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    // Send QUIT
    stream.write_all(b"QUIT\r\n").await.unwrap();
    timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    handle.abort();

    let events = state.get_events();
    let cred_events: Vec<_> = events.iter().filter(|e| e.credentials.is_some()).collect();
    assert!(
        cred_events.len() >= 2,
        "Expected at least 2 credential events, got {}",
        cred_events.len()
    );

    let has_user = cred_events.iter().any(|e| {
        e.protocol == "FTP"
            && e.credentials.as_ref().unwrap().username == Some("testuser".to_string())
    });
    let has_pass = cred_events.iter().any(|e| {
        e.protocol == "FTP"
            && e.credentials.as_ref().unwrap().password == Some("secret123".to_string())
    });
    assert!(has_user, "Expected FTP USER event with username testuser");
    assert!(has_pass, "Expected FTP PASS event with password secret123");
}

// ========== Telnet Tests ==========

#[tokio::test]
async fn test_telnet_login_capture() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(ultimate_honeypot::protocols::telnet::run_telnet_honeypot(
        "127.0.0.1".to_string(),
        port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1024];

    // Read banner + login prompt
    timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    // Send username
    stream.write_all(b"admin\r\n").await.unwrap();
    timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    // Send password
    stream.write_all(b"password123\r\n").await.unwrap();
    timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    handle.abort();

    let events = state.get_events();
    let cred_events: Vec<_> = events.iter().filter(|e| e.credentials.is_some()).collect();
    assert!(
        cred_events.len() >= 2,
        "Expected at least 2 credential events, got {}",
        cred_events.len()
    );

    let has_user = cred_events.iter().any(|e| {
        e.protocol == "TELNET"
            && e.credentials.as_ref().unwrap().username == Some("admin".to_string())
    });
    let has_pass = cred_events.iter().any(|e| {
        e.protocol == "TELNET"
            && e.credentials.as_ref().unwrap().password == Some("password123".to_string())
    });
    assert!(has_user, "Expected TELNET username event with admin");
    assert!(has_pass, "Expected TELNET password event with password123");
}

// ========== HTTP Tests ==========

#[tokio::test]
async fn test_http_root() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(ultimate_honeypot::http::run_http_honeypot(
        "127.0.0.1".to_string(),
        port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let response = make_request(&addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(response.contains("200 OK"));

    handle.abort();
}

#[tokio::test]
async fn test_http_wp_admin() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(ultimate_honeypot::http::run_http_honeypot(
        "127.0.0.1".to_string(),
        port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let response = make_request(&addr, "GET /wp-admin/ HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(response.contains("200 OK"));
    assert!(response.contains("wp-admin") || response.contains("WordPress"));

    handle.abort();
}

#[tokio::test]
async fn test_http_env_file() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(ultimate_honeypot::http::run_http_honeypot(
        "127.0.0.1".to_string(),
        port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let response = make_request(&addr, "GET /.env HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(response.contains("200 OK"));
    assert!(response.contains("DB_PASSWORD") || response.contains("APP_KEY"));

    handle.abort();
}

// ========== Redis Tests ==========

#[tokio::test]
async fn test_redis_ping() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(ultimate_honeypot::protocols::redis::run_redis_honeypot(
        "127.0.0.1".to_string(),
        port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"PING\r\n").await.unwrap();
    let mut buf = [0u8; 1024];
    let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(response.contains("+PONG"));

    handle.abort();
}

#[tokio::test]
async fn test_redis_auth_capture() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(ultimate_honeypot::protocols::redis::run_redis_honeypot(
        "127.0.0.1".to_string(),
        port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream
        .write_all(b"AUTH mysecretpassword\r\n")
        .await
        .unwrap();
    let mut buf = [0u8; 1024];
    timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    handle.abort();

    let events = state.get_events();
    let auth_events: Vec<_> = events
        .iter()
        .filter(|e| {
            e.credentials
                .as_ref()
                .map(|c| c.auth_type == "redis_auth")
                .unwrap_or(false)
        })
        .collect();
    assert_eq!(auth_events.len(), 1);
    assert_eq!(
        auth_events[0].credentials.as_ref().unwrap().password,
        Some("mysecretpassword".to_string())
    );
}

// ========== Memcached Tests ==========

#[tokio::test]
async fn test_memcached_version() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(
        ultimate_honeypot::protocols::memcached::run_memcached_honeypot(
            "127.0.0.1".to_string(),
            port,
            state.clone(),
        ),
    );

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    stream.write_all(b"version\r\n").await.unwrap();
    let mut buf = [0u8; 1024];
    let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    let response = String::from_utf8_lossy(&buf[..n]);
    assert!(response.contains("VERSION 1.6.6-honeypot"));

    handle.abort();
}

// ========== Elasticsearch Tests ==========

#[tokio::test]
async fn test_elasticsearch_root() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(
        ultimate_honeypot::protocols::elasticsearch::run_elasticsearch_honeypot(
            "127.0.0.1".to_string(),
            port,
            state.clone(),
        ),
    );

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let response = make_request(&addr, "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n").await;
    assert!(response.contains("200 OK"));
    assert!(response.contains("es-honeypot-node"));
    assert!(response.contains("Elasticsearch"));

    handle.abort();
}

// ========== VNC Tests ==========

#[tokio::test]
async fn test_vnc_handshake() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(ultimate_honeypot::protocols::vnc::run_vnc_honeypot(
        "127.0.0.1".to_string(),
        port,
        state.clone(),
    ));

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    let mut buf = [0u8; 1024];

    // Read RFB greeting
    let n = timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    let greeting = String::from_utf8_lossy(&buf[..n]);
    assert!(greeting.contains("RFB 003.008"));

    // Send client version
    stream.write_all(b"RFB 003.008\n").await.unwrap();

    // Read security type
    let _n = timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(buf[0], 0x01); // Security type 1 (None)

    // Send security type selection
    stream.write_all(&[0x01]).await.unwrap();

    // Read security result
    let _n = timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf[..4], &[0x00, 0x00, 0x00, 0x00]); // OK

    handle.abort();
}

// ========== Bitcoin RPC Tests ==========

#[tokio::test]
async fn test_bitcoin_rpc_auth_capture() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(
        ultimate_honeypot::protocols::bitcoin_rpc::run_bitcoin_rpc_honeypot(
            "127.0.0.1".to_string(),
            port,
            state.clone(),
        ),
    );

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let mut stream = TcpStream::connect(addr).await.unwrap();
    // Basic auth: user:pass -> dXNlcjpwYXNz
    stream.write_all(b"POST / HTTP/1.1\r\nHost: localhost\r\nAuthorization: Basic dXNlcjpwYXNz\r\nContent-Length: 0\r\n\r\n").await.unwrap();
    let mut buf = [0u8; 2048];
    timeout(Duration::from_secs(2), stream.read(&mut buf))
        .await
        .unwrap()
        .unwrap();

    handle.abort();

    let events = state.get_events();
    let rpc_events: Vec<_> = events
        .iter()
        .filter(|e| e.protocol == "BITCOIN_RPC")
        .collect();
    assert_eq!(rpc_events.len(), 1);
    assert_eq!(
        rpc_events[0].credentials.as_ref().unwrap().password,
        Some("dXNlcjpwYXNz".to_string())
    );
}

// ========== Cardano Wallet Tests ==========

#[tokio::test]
async fn test_cardano_wallet_request() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(
        ultimate_honeypot::protocols::cardano_wallet::run_cardano_wallet_honeypot(
            "127.0.0.1".to_string(),
            port,
            state.clone(),
        ),
    );

    tokio::time::sleep(Duration::from_millis(200)).await;
    wait_for_server(&addr).await;

    let _response = make_request(
        &addr,
        "GET /v2/wallets HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer testtoken\r\n\r\n",
    )
    .await;

    handle.abort();

    tokio::time::sleep(Duration::from_millis(100)).await;

    let events = state.get_events();
    let wallet_events: Vec<_> = events
        .iter()
        .filter(|e| e.protocol == "CARDANO_WALLET")
        .collect();
    assert!(
        !wallet_events.is_empty(),
        "Expected at least 1 CARDANO_WALLET event, got {}",
        wallet_events.len()
    );
    assert!(
        wallet_events
            .iter()
            .any(|e| e.path == Some("/v2/wallets".to_string())),
        "Expected event with path /v2/wallets"
    );
}

// ========== Solana RPC Tests ==========

#[tokio::test]
async fn test_solana_rpc_request() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(
        ultimate_honeypot::protocols::solana_rpc::run_solana_rpc_honeypot(
            "127.0.0.1".to_string(),
            port,
            state.clone(),
        ),
    );

    tokio::time::sleep(Duration::from_millis(500)).await;
    wait_for_server(&addr).await;

    let req = r#"{"jsonrpc":"2.0","method":"getHealth","id":1}"#;
    let request = format!(
        "POST / HTTP/1.1\r\nHost: localhost\r\nContent-Length: {}\r\n\r\n{}",
        req.len(),
        req
    );

    // Retry up to 3 times
    let mut success = false;
    for _ in 0..3 {
        let response = make_request(&addr, &request).await;
        if response.contains("200 OK") {
            success = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }

    handle.abort();

    assert!(success, "Solana RPC did not respond with 200 OK");

    let events = state.get_events();
    let rpc_events: Vec<_> = events
        .iter()
        .filter(|e| e.protocol == "SOLANA_RPC")
        .collect();
    assert!(!rpc_events.is_empty());
    assert!(rpc_events[0].body.as_ref().unwrap().contains("getHealth"));
}
