// Ultimate Honeypot - Multi-protocol honeypot (SSH, FTP, Telnet, HTTP, SMTP, SMB, RDP, MSSQL, Memcached, Elasticsearch, VNC, Bitcoin, Ethereum, Zcash, Cardano, Monero, Solana, etc.)

mod config;
mod fake_responses;
mod http;
mod mgmt;
mod protocols;
mod state;

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::Ordering;
use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use tokio::signal;
use tokio::task::JoinSet;
use tracing::{error, info};

use crate::config::HoneypotConfig;
use crate::state::HoneypotState;

/// Format bind address and port into a proper socket address string.
/// Handles both IPv4 (0.0.0.0:22) and IPv6 ([::]:22) correctly.
fn format_bind_addr(bind: &str, port: u16) -> String {
    // Parse the bind address as an IP address
    let ip: IpAddr = bind.parse().unwrap_or_else(|_| "0.0.0.0".parse().unwrap());
    let addr = SocketAddr::new(ip, port);
    addr.to_string()
}

#[derive(Parser, Debug)]
#[command(name = "ultimate-honeypot", version, about = "Multi-protocol honeypot")]
struct Args {
    #[arg(short, long, help = "Path to config file (TOML)")]
    config: Option<String>,

    #[arg(long, help = "Bind address (overrides config)")]
    bind: Option<String>,

    #[arg(long, help = "Log level (overrides config)")]
    log_level: Option<String>,

    #[arg(long, help = "List all configured protocols and ports")]
    list: bool,
}

/// Shutdown signal is stored in HoneypotState.shutdown

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Load configuration
    let config = HoneypotConfig::load(args.config.as_deref())?;

    // CLI overrides (clone to avoid partial move)
    let bind = args.bind.unwrap_or_else(|| config.server.bind.clone());
    let log_level = args
        .log_level
        .unwrap_or_else(|| config.server.log_level.clone());

    tracing_subscriber::fmt().with_env_filter(&log_level).init();

    if args.list {
        print_config(&config, &bind, &log_level);
        return Ok(());
    }

    let state = Arc::new(HoneypotState::with_max_events(config.resources.max_events));

    info!("Starting Ultimate Honeypot on {}", bind);
    info!(
        "  Config: {:?}",
        args.config.as_deref().unwrap_or("defaults")
    );
    info!("  Bind: {}", bind);
    info!("  Log Level: {}", log_level);

    // Spawn shutdown signal listener (Ctrl+C / SIGTERM)
    let state_clone = state.clone();
    tokio::spawn(async move {
        let ctrl_c = async {
            signal::ctrl_c()
                .await
                .expect("failed to install Ctrl+C handler");
        };

        #[cfg(unix)]
        let term = async {
            signal::unix::signal(signal::unix::SignalKind::terminate())
                .expect("failed to install SIGTERM handler")
                .recv()
                .await;
        };

        #[cfg(not(unix))]
        let term = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {},
            _ = term => {},
        }

        info!("Shutdown signal received, stopping services...");
        state_clone.shutdown.store(true, Ordering::SeqCst);
    });

    // Build a JoinSet for structured concurrency - all tasks complete or are
    // shut down together, ensuring no leaked tasks on shutdown.
    let mut join_set = JoinSet::new();

    // Spawn all enabled honeypot services
    spawn_service(
        &mut join_set,
        "HTTP",
        "http",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::http::run_http_honeypot(bind, port, state)),
    );
    spawn_service(
        &mut join_set,
        "HTTPS",
        "https",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::http::run_https_honeypot(bind, port, state)),
    );
    spawn_service(
        &mut join_set,
        "SSH",
        "ssh",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::protocols::ssh::run_ssh_honeypot(bind, port, state)),
    );
    spawn_service(
        &mut join_set,
        "FTP",
        "ftp",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::protocols::ftp::run_ftp_honeypot(bind, port, state)),
    );
    spawn_service(
        &mut join_set,
        "Telnet",
        "telnet",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::telnet::run_telnet_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "SMTP",
        "smtp",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::protocols::smtp::run_smtp_honeypot(bind, port, state)),
    );
    spawn_service(
        &mut join_set,
        "POP3",
        "pop3",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::protocols::pop3::run_pop3_honeypot(bind, port, state)),
    );
    spawn_service(
        &mut join_set,
        "IMAP",
        "imap",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::protocols::imap::run_imap_honeypot(bind, port, state)),
    );
    spawn_service(
        &mut join_set,
        "MySQL",
        "mysql",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::mysql::run_mysql_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "PostgreSQL",
        "postgres",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::postgres::run_postgres_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "Redis",
        "redis",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::redis::run_redis_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "MongoDB",
        "mongodb",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::mongodb::run_mongo_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "SMB",
        "smb",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::protocols::smb::run_smb_honeypot(bind, port, state)),
    );
    spawn_service(
        &mut join_set,
        "RDP",
        "rdp",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::protocols::rdp::run_rdp_honeypot(bind, port, state)),
    );
    spawn_service(
        &mut join_set,
        "MSSQL",
        "mssql",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::mssql::run_mssql_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "Memcached",
        "memcached",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::memcached::run_memcached_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "Elasticsearch",
        "elasticsearch",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::elasticsearch::run_elasticsearch_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "VNC",
        "vnc",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::protocols::vnc::run_vnc_honeypot(bind, port, state)),
    );
    spawn_service(
        &mut join_set,
        "Bitcoin P2P",
        "bitcoin_p2p",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::bitcoin_p2p::run_bitcoin_p2p_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "Bitcoin RPC",
        "bitcoin_rpc",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::bitcoin_rpc::run_bitcoin_rpc_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "Ethereum P2P",
        "ethereum_p2p",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::ethereum_p2p::run_ethereum_p2p_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "Ethereum RPC",
        "ethereum_rpc",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::ethereum_rpc::run_ethereum_rpc_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "Zcash P2P",
        "zcash_p2p",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::zcash_p2p::run_zcash_p2p_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "Cardano Wallet",
        "cardano_wallet",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(
                crate::protocols::cardano_wallet::run_cardano_wallet_honeypot(bind, port, state),
            )
        },
    );
    spawn_service(
        &mut join_set,
        "Monero P2P",
        "monero_p2p",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::monero_p2p::run_monero_p2p_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "Solana RPC",
        "solana_rpc",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| {
            Box::pin(crate::protocols::solana_rpc::run_solana_rpc_honeypot(
                bind, port, state,
            ))
        },
    );
    spawn_service(
        &mut join_set,
        "Management API",
        "management",
        &config,
        &bind,
        state.clone(),
        |bind, port, state| Box::pin(crate::mgmt::run_mgmt_api(bind, port, state)),
    );

    // Wait for all services to complete (they run until shutdown is signaled)
    while let Some(result) = join_set.join_next().await {
        match result {
            Ok(Ok(())) => {
                info!("Service shut down cleanly");
            }
            Ok(Err(e)) => {
                error!("Service error: {}", e);
            }
            Err(e) => {
                error!("Task join error: {}", e);
            }
        }
    }

    info!("All services stopped. Goodbye.");
    Ok(())
}

/// Spawn a honeypot service if it is enabled in the config.
fn spawn_service<F, Fut>(
    join_set: &mut JoinSet<Result<(), anyhow::Error>>,
    name: &str,
    key: &str,
    config: &HoneypotConfig,
    bind: &str,
    state: Arc<HoneypotState>,
    runner: F,
) where
    F: Fn(String, u16, Arc<HoneypotState>) -> Fut + Send + 'static,
    Fut: std::future::Future<Output = Result<(), anyhow::Error>> + Send + 'static,
{
    if !config.is_protocol_enabled(key) {
        info!("  {}: disabled", name);
        return;
    }

    let port = config.get_port(key);
    // Format bind address correctly for IPv4/IPv6 (for logging)
    let bind_addr = format_bind_addr(bind, port);
    info!("  {}: {}", name, bind_addr);

    // Pass the raw bind IP to runner (runner handles SocketAddr formatting)
    let bind_ip = bind.to_string();
    let state = state.clone();
    join_set.spawn(async move { runner(bind_ip, port, state).await });
}

/// Print the configuration summary.
fn print_config(config: &HoneypotConfig, bind: &str, log_level: &str) {
    println!("Ultimate Honeypot Configuration:");
    println!("  Bind: {}", bind);
    println!("  Log Level: {}", log_level);
    println!();
    println!("Protocols:");
    let protocols = [
        ("HTTP", "http"),
        ("HTTPS", "https"),
        ("SSH", "ssh"),
        ("FTP", "ftp"),
        ("Telnet", "telnet"),
        ("SMTP", "smtp"),
        ("POP3", "pop3"),
        ("IMAP", "imap"),
        ("MySQL", "mysql"),
        ("PostgreSQL", "postgres"),
        ("Redis", "redis"),
        ("MongoDB", "mongodb"),
        ("SMB", "smb"),
        ("RDP", "rdp"),
        ("MSSQL", "mssql"),
        ("Memcached", "memcached"),
        ("Elasticsearch", "elasticsearch"),
        ("VNC", "vnc"),
        ("Bitcoin P2P", "bitcoin_p2p"),
        ("Bitcoin RPC", "bitcoin_rpc"),
        ("Ethereum P2P", "ethereum_p2p"),
        ("Ethereum RPC", "ethereum_rpc"),
        ("Zcash P2P", "zcash_p2p"),
        ("Cardano Wallet", "cardano_wallet"),
        ("Monero P2P", "monero_p2p"),
        ("Solana RPC", "solana_rpc"),
        ("Management API", "management"),
    ];
    for (name, key) in protocols {
        let enabled = if config.is_protocol_enabled(key) {
            "✓"
        } else {
            "✗"
        };
        let port = config.get_port(key);
        println!("  {} {}  Port: {}", enabled, name, port);
    }
    println!();
    println!(
        "Resources: CPU {}%, Memory {} MB",
        config.resources.cpu_percent, config.resources.memory_mb
    );
}
