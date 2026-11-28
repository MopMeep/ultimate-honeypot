// Honeypot state and event structures

use std::collections::{HashMap, VecDeque};
use std::sync::{atomic::AtomicBool, Mutex};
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

/// Maximum number of events to keep in memory (configurable via env var)
const DEFAULT_MAX_EVENTS: u32 = 100_000;

#[derive(Debug, Clone)]
pub struct HoneypotState {
    pub events: Arc<DashMap<String, HoneyEvent>>,
    // LRU tracking: event IDs in order of insertion (oldest first)
    event_order: Arc<Mutex<VecDeque<String>>>,
    pub start_time: SystemTime,
    pub shutdown: Arc<AtomicBool>,
    max_events: u32,
}

impl HoneypotState {
    pub fn new() -> Self {
        Self::with_max_events(DEFAULT_MAX_EVENTS)
    }

    pub fn with_max_events(max_events: u32) -> Self {
        let capacity = max_events.min(1_000_000) as usize;
        Self {
            events: Arc::new(DashMap::new()),
            event_order: Arc::new(Mutex::new(VecDeque::with_capacity(capacity))),
            start_time: SystemTime::now(),
            shutdown: Arc::new(AtomicBool::new(false)),
            max_events,
        }
    }

    pub fn record_event(&self, event: HoneyEvent) {
        // Check if we need to evict oldest events
        if self.events.len() as u32 >= self.max_events {
            // Evict oldest events (10% of max)
            let evict_count = ((self.max_events / 10).max(1)) as usize;
            let mut order = self.event_order.lock().unwrap();
            for _ in 0..evict_count {
                if let Some(oldest_id) = order.pop_front() {
                    self.events.remove(&oldest_id);
                }
            }
        }

        let event_id = event.id.clone();
        self.events.insert(event_id.clone(), event);
        self.event_order.lock().unwrap().push_back(event_id);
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
