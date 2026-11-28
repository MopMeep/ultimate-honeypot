// Common test utilities

use std::sync::Arc;
use tokio::net::TcpListener;
use ultimate_honeypot::state::{Credentials, HoneyEvent, HoneypotState};

pub fn test_state() -> Arc<HoneypotState> {
    Arc::new(HoneypotState::new())
}

pub async fn find_free_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    port
}

#[allow(dead_code)]
pub fn create_test_event(protocol: &str, source_ip: &str) -> HoneyEvent {
    HoneyEvent {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: chrono::Utc::now(),
        protocol: protocol.to_string(),
        source_ip: source_ip.to_string(),
        source_port: 12345,
        destination_port: 80,
        method: Some("test".to_string()),
        path: None,
        headers: std::collections::HashMap::new(),
        body: None,
        credentials: None,
        raw_data: None,
    }
}

#[allow(dead_code)]
pub fn create_cred_event(protocol: &str, user: &str, pass: &str) -> HoneyEvent {
    HoneyEvent {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: chrono::Utc::now(),
        protocol: protocol.to_string(),
        source_ip: "10.0.0.1".to_string(),
        source_port: 12345,
        destination_port: 80,
        method: Some("auth".to_string()),
        path: None,
        headers: std::collections::HashMap::new(),
        body: None,
        credentials: Some(Credentials {
            username: Some(user.to_string()),
            password: Some(pass.to_string()),
            auth_type: "test".to_string(),
        }),
        raw_data: None,
    }
}
