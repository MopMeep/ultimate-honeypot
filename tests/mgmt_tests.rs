// Management API tests

mod common;

use common::{find_free_port, test_state};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::{timeout, Duration};
use ultimate_honeypot::mgmt::run_mgmt_api;
use ultimate_honeypot::state::{Credentials, HoneyEvent};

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

async fn wait_for_server(addr: &std::net::SocketAddr) {
    for _ in 0..50 {
        if TcpStream::connect(addr).await.is_ok() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn test_mgmt_health_endpoint() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(run_mgmt_api("127.0.0.1".to_string(), port, state.clone()));

    wait_for_server(&addr).await;

    let response = make_request(&addr, "GET /health HTTP/1.1\r\nHost: localhost\r\n\r\n").await;

    assert!(response.contains("200 OK"));
    assert!(response.contains("OK"));

    handle.abort();
}

#[tokio::test]
async fn test_mgmt_stats_empty() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(run_mgmt_api("127.0.0.1".to_string(), port, state.clone()));

    wait_for_server(&addr).await;

    let response = make_request(&addr, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n").await;

    assert!(response.contains("200 OK"));
    assert!(response.contains("total_events"));
    assert!(response.contains("0"));

    handle.abort();
}

#[tokio::test]
async fn test_mgmt_stats_with_events() {
    let state = test_state();

    // Add some test events
    for i in 0..5 {
        state.record_event(HoneyEvent {
            id: format!("test-{}", i),
            timestamp: chrono::Utc::now(),
            protocol: if i % 2 == 0 { "SSH" } else { "FTP" }.to_string(),
            source_ip: format!("192.168.1.{}", i),
            source_port: 12345 + i as u16,
            destination_port: 22,
            method: Some("password".to_string()),
            path: None,
            headers: std::collections::HashMap::new(),
            body: None,
            credentials: Some(Credentials {
                username: Some("admin".to_string()),
                password: Some(format!("pass{}", i)),
                auth_type: "ssh_password".to_string(),
            }),
            raw_data: None,
        });
    }

    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(run_mgmt_api("127.0.0.1".to_string(), port, state.clone()));

    wait_for_server(&addr).await;

    let response = make_request(&addr, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n").await;

    assert!(response.contains("200 OK"));
    assert!(response.contains("total_events"));
    assert!(response.contains("5"));
    assert!(response.contains("credentials_captured"));
    assert!(response.contains("SSH"));
    assert!(response.contains("FTP"));

    handle.abort();
}

#[tokio::test]
async fn test_mgmt_events_endpoint() {
    let state = test_state();

    // Add test event
    state.record_event(HoneyEvent {
        id: "event-1".to_string(),
        timestamp: chrono::Utc::now(),
        protocol: "SSH".to_string(),
        source_ip: "10.0.0.1".to_string(),
        source_port: 50000,
        destination_port: 22,
        method: Some("password".to_string()),
        path: None,
        headers: std::collections::HashMap::new(),
        body: None,
        credentials: Some(Credentials {
            username: Some("root".to_string()),
            password: Some("toor".to_string()),
            auth_type: "ssh_password".to_string(),
        }),
        raw_data: None,
    });

    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(run_mgmt_api("127.0.0.1".to_string(), port, state.clone()));

    wait_for_server(&addr).await;

    let response = make_request(&addr, "GET /events HTTP/1.1\r\nHost: localhost\r\n\r\n").await;

    assert!(response.contains("200 OK"));
    assert!(response.contains("event-1"));
    assert!(response.contains("SSH"));
    assert!(response.contains("root"));
    assert!(response.contains("toor"));

    handle.abort();
}

#[tokio::test]
async fn test_mgmt_404() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(run_mgmt_api("127.0.0.1".to_string(), port, state.clone()));

    wait_for_server(&addr).await;

    let response = make_request(
        &addr,
        "GET /nonexistent HTTP/1.1\r\nHost: localhost\r\n\r\n",
    )
    .await;

    assert!(response.contains("404 Not Found"));

    handle.abort();
}

#[tokio::test]
async fn test_mgmt_json_format() {
    let state = test_state();
    let port = find_free_port().await;
    let addr: std::net::SocketAddr = format!("127.0.0.1:{}", port).parse().unwrap();

    let handle = tokio::spawn(run_mgmt_api("127.0.0.1".to_string(), port, state.clone()));

    wait_for_server(&addr).await;

    let response = make_request(&addr, "GET /stats HTTP/1.1\r\nHost: localhost\r\n\r\n").await;

    // Extract JSON body (after headers)
    let body_start = response.find("\r\n\r\n").unwrap() + 4;
    let json_body = &response[body_start..];

    // Should be valid JSON
    let parsed: serde_json::Value = serde_json::from_str(json_body).unwrap();
    assert!(parsed.is_object());
    assert!(parsed.get("total_events").is_some());
    assert!(parsed.get("by_protocol").is_some());
    assert!(parsed.get("credentials_captured").is_some());
    assert!(parsed.get("top_ips").is_some());
    assert!(parsed.get("uptime_seconds").is_some());

    handle.abort();
}
