// HTTP/HTTPS honeypot handlers

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::Result;
use axum::{
    body::Body,
    extract::{ConnectInfo, Extension},
    http::{HeaderMap, Method, Uri},
    response::{Html, IntoResponse},
    routing::any,
    Router,
};
use base64::{engine::general_purpose, Engine as _};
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

use crate::state::{Credentials, HoneypotState, HoneyEvent};
use crate::fake_responses::get_fake_http_response;


pub fn build_http_router(state: Arc<HoneypotState>) -> Router {
    Router::new()
        .route("/", any(http_handler))
        .route("/*path", any(http_handler))
        .layer(Extension(state))
        // Middleware stack (outermost = last added with Router::layer):
        // RequestBodyLimit → Timeout → Trace → handler
        .layer(RequestBodyLimitLayer::new(1024 * 1024)) // 1 MiB max body
        .layer(TimeoutLayer::new(Duration::from_secs(30)))
        .layer(TraceLayer::new_for_http())
}

async fn http_handler(
    Extension(state): Extension<Arc<HoneypotState>>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: Body,
) -> impl IntoResponse {
    let body_bytes = axum::body::to_bytes(body, usize::MAX).await.unwrap_or_default();
    let body_str = String::from_utf8_lossy(&body_bytes).to_string();

    let uri_path = uri.path().to_string();

    record_http_event(state, addr, method, uri, headers, body_str).await;

    Html(get_fake_http_response(&uri_path))
}

async fn record_http_event(
    state: Arc<HoneypotState>,
    addr: SocketAddr,
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    body: String,
) {
    let mut header_map = HashMap::new();
    for (k, v) in headers.iter() {
        header_map.insert(k.to_string(), v.to_str().unwrap_or("").to_string());
    }

    let credentials = extract_http_credentials(&header_map, &body);

    let event = HoneyEvent {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: chrono::Utc::now(),
        protocol: "HTTP".to_string(),
        source_ip: addr.ip().to_string(),
        source_port: addr.port(),
        destination_port: uri.port()
            .and_then(|p| p.as_str().parse::<u16>().ok())
            .unwrap_or(80),
        method: Some(method.to_string()),
        path: Some(uri.path().to_string()),
        headers: header_map,
        body: if body.is_empty() { None } else { Some(body) },
        credentials,
        raw_data: None,
    };
    state.record_event(event);
}

fn extract_http_credentials(headers: &HashMap<String, String>, _body: &str) -> Option<Credentials> {
    if let Some(auth) = headers.get("authorization") {
        if auth.starts_with("Basic ") {
            let encoded = auth.trim_start_matches("Basic ");
            if let Ok(decoded) = general_purpose::STANDARD.decode(encoded) {
                if let Ok(creds) = String::from_utf8(decoded) {
                    let parts: Vec<&str> = creds.splitn(2, ':').collect();
                    return Some(Credentials {
                        username: parts.get(0).map(|s| s.to_string()),
                        password: parts.get(1).map(|s| s.to_string()),
                        auth_type: "basic".to_string(),
                    });
                }
            }
        }
    }
    None
}

pub async fn run_http_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let app = build_http_router(state.clone());
    let addr: SocketAddr = format!("{}:{}", bind, port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!("HTTP honeypot listening on {}", addr);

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

pub async fn run_https_honeypot(
    bind: String,
    port: u16,
    state: Arc<HoneypotState>,
) -> Result<()> {
    let app = build_http_router(state.clone());
    let addr: SocketAddr = format!("{}:{}", bind, port).parse()?;
    let listener = tokio::net::TcpListener::bind(addr).await?;
    info!("HTTPS honeypot listening on {}", addr);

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