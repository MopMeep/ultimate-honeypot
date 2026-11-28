// State module tests

use std::sync::Arc;
use ultimate_honeypot::state::{Credentials, HoneyEvent, HoneypotState};

#[test]
fn test_state_creation() {
    let state = HoneypotState::new();
    let events = state.get_events();
    assert_eq!(events.len(), 0);
}

#[test]
fn test_record_single_event() {
    let state = HoneypotState::new();

    let event = HoneyEvent {
        id: "test-1".to_string(),
        timestamp: chrono::Utc::now(),
        protocol: "SSH".to_string(),
        source_ip: "192.168.1.1".to_string(),
        source_port: 12345,
        destination_port: 22,
        method: Some("password".to_string()),
        path: None,
        headers: std::collections::HashMap::new(),
        body: None,
        credentials: Some(Credentials {
            username: Some("admin".to_string()),
            password: Some("password123".to_string()),
            auth_type: "ssh_password".to_string(),
        }),
        raw_data: None,
    };

    state.record_event(event.clone());
    let events = state.get_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].id, "test-1");
    assert_eq!(events[0].protocol, "SSH");
}

#[test]
fn test_record_multiple_events() {
    let state = HoneypotState::new();

    for i in 0..10 {
        let event = HoneyEvent {
            id: format!("test-{}", i),
            timestamp: chrono::Utc::now(),
            protocol: "SSH".to_string(),
            source_ip: format!("192.168.1.{}", i),
            source_port: 12345 + i,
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
        };
        state.record_event(event);
    }

    let events = state.get_events();
    assert_eq!(events.len(), 10);
}

#[test]
fn test_different_protocols() {
    let state = HoneypotState::new();

    let protocols = [
        "SSH",
        "FTP",
        "TELNET",
        "HTTP",
        "SMTP",
        "BITCOIN_RPC",
        "ETHEREUM_RPC",
    ];

    for (i, proto) in protocols.iter().enumerate() {
        let event = HoneyEvent {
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
            credentials: None,
            raw_data: None,
        };
        state.record_event(event);
    }

    let events = state.get_events();
    assert_eq!(events.len(), 7);

    // Verify all protocols recorded
    let recorded: std::collections::HashSet<_> =
        events.iter().map(|e| e.protocol.clone()).collect();
    for proto in protocols {
        assert!(recorded.contains(proto), "Missing protocol: {}", proto);
    }
}

#[test]
fn test_concurrent_event_recording() {
    let state = Arc::new(HoneypotState::new());
    let mut handles = vec![];

    for i in 0..100 {
        let state = state.clone();
        let handle = std::thread::spawn(move || {
            let event = HoneyEvent {
                id: format!("concurrent-{}", i),
                timestamp: chrono::Utc::now(),
                protocol: "SSH".to_string(),
                source_ip: "10.0.0.1".to_string(),
                source_port: 50000 + i,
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
            };
            state.record_event(event);
        });
        handles.push(handle);
    }

    for handle in handles {
        handle.join().unwrap();
    }

    let events = state.get_events();
    assert_eq!(events.len(), 100);
}

#[test]
fn test_event_with_raw_data() {
    let state = HoneypotState::new();

    let event = HoneyEvent {
        id: "raw-test".to_string(),
        timestamp: chrono::Utc::now(),
        protocol: "MONGODB".to_string(),
        source_ip: "10.0.0.1".to_string(),
        source_port: 50000,
        destination_port: 27017,
        method: Some("wire".to_string()),
        path: None,
        headers: std::collections::HashMap::new(),
        body: None,
        credentials: None,
        raw_data: Some("3a00000001000000".to_string()),
    };

    state.record_event(event);
    let events = state.get_events();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].raw_data, Some("3a00000001000000".to_string()));
}

#[test]
fn test_credentials_capture() {
    let state = HoneypotState::new();

    let event = HoneyEvent {
        id: "cred-test".to_string(),
        timestamp: chrono::Utc::now(),
        protocol: "FTP".to_string(),
        source_ip: "10.0.0.1".to_string(),
        source_port: 50000,
        destination_port: 21,
        method: Some("USER".to_string()),
        path: Some("USER admin".to_string()),
        headers: std::collections::HashMap::new(),
        body: None,
        credentials: Some(Credentials {
            username: Some("admin".to_string()),
            password: None,
            auth_type: "ftp_username".to_string(),
        }),
        raw_data: None,
    };

    state.record_event(event);
    let events = state.get_events();
    assert_eq!(
        events[0].credentials.as_ref().unwrap().username,
        Some("admin".to_string())
    );
    assert_eq!(
        events[0].credentials.as_ref().unwrap().auth_type,
        "ftp_username"
    );
}
