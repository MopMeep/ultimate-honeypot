// Shared shutdown signal for graceful service termination

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// Shared atomic boolean used to signal all honeypot services to shut down.
/// Set to `true` when Ctrl+C or SIGTERM is received.
pub type Shutdown = Arc<AtomicBool>;

/// Create a new `Shutdown` signal in the non-shutdown state.
pub fn new() -> Shutdown {
    Arc::new(AtomicBool::new(false))
}

/// Check whether shutdown has been requested.
pub fn is_shutdown(shutdown: &Shutdown) -> bool {
    shutdown.load(Ordering::Relaxed)
}

/// Request shutdown of all services.
pub fn request(shutdown: &Shutdown) {
    shutdown.store(true, Ordering::SeqCst);
}

/// Wait until shutdown is requested, checking every interval.
pub async fn wait(shutdown: &Shutdown, interval_ms: u64) {
    while !is_shutdown(shutdown) {
        tokio::time::sleep(std::time::Duration::from_millis(interval_ms)).await;
    }
}
