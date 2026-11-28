// Honeypot state and event structures

use std::collections::HashMap;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::SystemTime;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneyEvent {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub protocol: String,
    pub source_ip: String,
    pub source_port: u16,
    pub destination_port: u16,
    pub method: Option<String>,
    pub path: Option<String>,
    pub headers: HashMap<String, String>,
    pub body: Option<String>,
    pub credentials: Option<Credentials>,
    pub raw_data: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Credentials {
    pub username: Option<String>,
    pub password: Option<String>,
    pub auth_type: String,
}

#[derive(Debug, Clone)]
pub struct HoneypotState {
    pub events: Arc<DashMap<String, HoneyEvent>>,
    pub start_time: SystemTime,
    pub shutdown: Arc<AtomicBool>,
}

impl HoneypotState {
    pub fn new() -> Self {
        Self {
            events: Arc::new(DashMap::new()),
            start_time: SystemTime::now(),
            shutdown: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn record_event(&self, event: HoneyEvent) {
        self.events.insert(event.id.clone(), event);
    }

    pub fn get_events(&self) -> Vec<HoneyEvent> {
        self.events.iter().map(|e| e.clone()).collect()
    }
}

impl Default for HoneypotState {
    fn default() -> Self {
        Self::new()
    }
}
