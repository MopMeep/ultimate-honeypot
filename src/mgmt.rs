// Management API handlers

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use anyhow::Result;
use axum::{
    extract::Extension,
    http::header,
    response::Json,
    routing::get,
    Router,
};
use serde_json::json;
use tower::ServiceBuilder;
use tower_http::{
    compression::CompressionLayer,
    limit::RequestBodyLimitLayer,
    request_id::{MakeRequestUuid, PropagateRequestIdLayer, SetRequestIdLayer},
    sensitive_headers::{SetSensitiveRequestHeadersLayer, SetSensitiveResponseHeadersLayer},
    timeout::TimeoutLayer,
    trace::TraceLayer,
};
use tracing::{error, info};

use crate::state::HoneypotState;


pub fn build_mgmt_router(state: Arc<HoneypotState>) -> Router {
    Router::new()
        .route("/stats", get(stats_handler))
        .route("/events", get(events_handler))
        .route("/health", get(health_handler))
        .layer(Extension(state))
        .layer(RequestBodyLimitLayer::new(1024 * 1024))
        .layer(TimeoutLayer::new(Duration::from_secs(30)))
        .layer(TraceLayer::new_for_http())
}

async fn stats_handler(Extension(state): Extension<Arc<HoneypotState>>) -> impl axum::response::IntoResponse {
    let events = state.get_events();
    let uptime = state.start_time.elapsed().unwrap_or_default();

    let mut by_protocol = HashMap::new();
    let mut by_ip = HashMap::new();
    let mut creds_count = 0;

    for e in &events {
        *by_protocol.entry(e.protocol.clone()).or_insert(0) += 1;
        *by_ip.entry(e.source_ip.clone()).or_insert(0) += 1;
        if e.credentials.is_some() { creds_count += 1; }
    }

    let mut top_ips: Vec<_> = by_ip.into_iter().collect();
    top_ips.sort_by(|a, b| b.1.cmp(&a.1));

    Json(json!({
        "uptime_seconds": uptime.as_secs(),
        "total_events": events.len(),
        "credentials_captured": creds_count,
        "by_protocol": by_protocol,
        "top_ips": top_ips.into_iter().take(10).collect::<Vec<_>>(),
    }))
}

async fn events_handler(Extension(state): Extension<Arc<HoneypotState>>) -> Json<Vec<crate::state::HoneyEvent>> {
    Json(state.get_events())
}

async fn health_handler() -> &'static str {
    "OK"
}

pub async fn run_mgmt_api(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let app = build_mgmt_router(state.clone());
    let addr: SocketAddr = format!("{}:{}", bind, port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!("Management API on {}", addr);

    let shutdown_clone = state.shutdown.clone();
    let shutdown_future = async move {
        loop {
            if state.shutdown.load(Ordering::Relaxed) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };

    axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
        .with_graceful_shutdown(shutdown_future)
        .await?;

    Ok(())
}