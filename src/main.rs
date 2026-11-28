// Ultimate Honeypot - Multi-protocol honeypot (SSH, FTP, Telnet, HTTP, SMTP, SMB, RDP, MSSQL, Memcached, Elasticsearch, VNC, Bitcoin, Ethereum, Zcash, Cardano, Monero, Solana, etc.)

mod config;
mod state;
mod http;
mod mgmt;
mod fake_responses;
mod protocols;

use std::sync::Arc;

use anyhow::Result;
use clap::Parser;
use tokio::signal;
use tracing::{info};

use crate::config::HoneypotConfig;
use crate::state::HoneypotState;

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

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    // Load configuration
    let config = HoneypotConfig::load(args.config.as_deref())?;

    // CLI overrides (clone to avoid partial move)
    let bind = args.bind.unwrap_or_else(|| config.server.bind.clone());
    let log_level = args.log_level.unwrap_or_else(|| config.server.log_level.clone());

    tracing_subscriber::fmt()
        .with_env_filter(&log_level)
        .init();

    if args.list {
        println!("Ultimate Honeypot Configuration:");
        println!("  Bind: {}", bind);
        println!("  Log Level: {}", log_level);
        println!();
        println!("Protocols:");
        let protocols = [
            ("HTTP", "http"), ("HTTPS", "https"), ("SSH", "ssh"), ("FTP", "ftp"),
            ("Telnet", "telnet"), ("SMTP", "smtp"), ("POP3", "pop3"), ("IMAP", "imap"),
            ("MySQL", "mysql"), ("PostgreSQL", "postgres"), ("Redis", "redis"), ("MongoDB", "mongodb"),
            ("SMB", "smb"), ("RDP", "rdp"), ("MSSQL", "mssql"), ("Memcached", "memcached"),
            ("Elasticsearch", "elasticsearch"), ("VNC", "vnc"),
            ("Bitcoin P2P", "bitcoin_p2p"), ("Bitcoin RPC", "bitcoin_rpc"),
            ("Ethereum P2P", "ethereum_p2p"), ("Ethereum RPC", "ethereum_rpc"),
            ("Zcash P2P", "zcash_p2p"), ("Cardano Wallet", "cardano_wallet"),
            ("Monero P2P", "monero_p2p"), ("Solana RPC", "solana_rpc"),
            ("Management API", "management"),
        ];
        for (name, key) in protocols {
            let enabled = if config.is_protocol_enabled(key) { "✓" } else { "✗" };
            let port = config.get_port(key);
            println!("  {} {}  Port: {}", enabled, name, port);
        }
        println!();
        println!("Resources: CPU {}%, Memory {} MB", config.resources.cpu_percent, config.resources.memory_mb);
        return Ok(());
    }

    let state = Arc::new(HoneypotState::new());

    info!("Starting Ultimate Honeypot on {}", bind);
    info!("  Config: {:?}", args.config.as_deref().unwrap_or("defaults"));
    info!("  Bind: {}", bind);
    info!("  Log Level: {}", log_level);

    // Spawn all honeypot services based on config
    let mut handles = Vec::new();

    // HTTP
    if config.is_protocol_enabled("http") {
        let port = config.get_port("http");
        info!("  HTTP: {}", port);
        handles.push(tokio::spawn(crate::http::run_http_honeypot(bind.clone(), port, state.clone())));
    }
    // HTTPS
    if config.is_protocol_enabled("https") {
        let port = config.get_port("https");
        info!("  HTTPS: {}", port);
        handles.push(tokio::spawn(crate::http::run_https_honeypot(bind.clone(), port, state.clone())));
    }
    // SSH
    if config.is_protocol_enabled("ssh") {
        let port = config.get_port("ssh");
        info!("  SSH: {}", port);
        handles.push(tokio::spawn(crate::protocols::ssh::run_ssh_honeypot(bind.clone(), port, state.clone())));
    }
    // FTP
    if config.is_protocol_enabled("ftp") {
        let port = config.get_port("ftp");
        info!("  FTP: {}", port);
        handles.push(tokio::spawn(crate::protocols::ftp::run_ftp_honeypot(bind.clone(), port, state.clone())));
    }
    // Telnet
    if config.is_protocol_enabled("telnet") {
        let port = config.get_port("telnet");
        info!("  Telnet: {}", port);
        handles.push(tokio::spawn(crate::protocols::telnet::run_telnet_honeypot(bind.clone(), port, state.clone())));
    }
    // SMTP
    if config.is_protocol_enabled("smtp") {
        let port = config.get_port("smtp");
        info!("  SMTP: {}", port);
        handles.push(tokio::spawn(crate::protocols::smtp::run_smtp_honeypot(bind.clone(), port, state.clone())));
    }
    // POP3
    if config.is_protocol_enabled("pop3") {
        let port = config.get_port("pop3");
        info!("  POP3: {}", port);
        handles.push(tokio::spawn(crate::protocols::pop3::run_pop3_honeypot(bind.clone(), port, state.clone())));
    }
    // IMAP
    if config.is_protocol_enabled("imap") {
        let port = config.get_port("imap");
        info!("  IMAP: {}", port);
        handles.push(tokio::spawn(crate::protocols::imap::run_imap_honeypot(bind.clone(), port, state.clone())));
    }
    // MySQL
    if config.is_protocol_enabled("mysql") {
        let port = config.get_port("mysql");
        info!("  MySQL: {}", port);
        handles.push(tokio::spawn(crate::protocols::mysql::run_mysql_honeypot(bind.clone(), port, state.clone())));
    }
    // PostgreSQL
    if config.is_protocol_enabled("postgres") {
        let port = config.get_port("postgres");
        info!("  PostgreSQL: {}", port);
        handles.push(tokio::spawn(crate::protocols::postgres::run_postgres_honeypot(bind.clone(), port, state.clone())));
    }
    // Redis
    if config.is_protocol_enabled("redis") {
        let port = config.get_port("redis");
        info!("  Redis: {}", port);
        handles.push(tokio::spawn(crate::protocols::redis::run_redis_honeypot(bind.clone(), port, state.clone())));
    }
    // MongoDB
    if config.is_protocol_enabled("mongodb") {
        let port = config.get_port("mongodb");
        info!("  MongoDB: {}", port);
        handles.push(tokio::spawn(crate::protocols::mongodb::run_mongo_honeypot(bind.clone(), port, state.clone())));
    }
    // SMB
    if config.is_protocol_enabled("smb") {
        let port = config.get_port("smb");
        info!("  SMB: {}", port);
        handles.push(tokio::spawn(crate::protocols::smb::run_smb_honeypot(bind.clone(), port, state.clone())));
    }
    // RDP
    if config.is_protocol_enabled("rdp") {
        let port = config.get_port("rdp");
        info!("  RDP: {}", port);
        handles.push(tokio::spawn(crate::protocols::rdp::run_rdp_honeypot(bind.clone(), port, state.clone())));
    }
    // MSSQL
    if config.is_protocol_enabled("mssql") {
        let port = config.get_port("mssql");
        info!("  MSSQL: {}", port);
        handles.push(tokio::spawn(crate::protocols::mssql::run_mssql_honeypot(bind.clone(), port, state.clone())));
    }
    // Memcached
    if config.is_protocol_enabled("memcached") {
        let port = config.get_port("memcached");
        info!("  Memcached: {}", port);
        handles.push(tokio::spawn(crate::protocols::memcached::run_memcached_honeypot(bind.clone(), port, state.clone())));
    }
    // Elasticsearch
    if config.is_protocol_enabled("elasticsearch") {
        let port = config.get_port("elasticsearch");
        info!("  Elasticsearch: {}", port);
        handles.push(tokio::spawn(crate::protocols::elasticsearch::run_elasticsearch_honeypot(bind.clone(), port, state.clone())));
    }
    // VNC
    if config.is_protocol_enabled("vnc") {
        let port = config.get_port("vnc");
        info!("  VNC: {}", port);
        handles.push(tokio::spawn(crate::protocols::vnc::run_vnc_honeypot(bind.clone(), port, state.clone())));
    }
    // Bitcoin P2P
    if config.is_protocol_enabled("bitcoin_p2p") {
        let port = config.get_port("bitcoin_p2p");
        info!("  Bitcoin P2P: {}", port);
        handles.push(tokio::spawn(crate::protocols::bitcoin_p2p::run_bitcoin_p2p_honeypot(bind.clone(), port, state.clone())));
    }
    // Bitcoin RPC
    if config.is_protocol_enabled("bitcoin_rpc") {
        let port = config.get_port("bitcoin_rpc");
        info!("  Bitcoin RPC: {}", port);
        handles.push(tokio::spawn(crate::protocols::bitcoin_rpc::run_bitcoin_rpc_honeypot(bind.clone(), port, state.clone())));
    }
    // Ethereum P2P
    if config.is_protocol_enabled("ethereum_p2p") {
        let port = config.get_port("ethereum_p2p");
        info!("  Ethereum P2P: {}", port);
        handles.push(tokio::spawn(crate::protocols::ethereum_p2p::run_ethereum_p2p_honeypot(bind.clone(), port, state.clone())));
    }
    // Ethereum RPC
    if config.is_protocol_enabled("ethereum_rpc") {
        let port = config.get_port("ethereum_rpc");
        info!("  Ethereum RPC: {}", port);
        handles.push(tokio::spawn(crate::protocols::ethereum_rpc::run_ethereum_rpc_honeypot(bind.clone(), port, state.clone())));
    }
    // Zcash P2P
    if config.is_protocol_enabled("zcash_p2p") {
        let port = config.get_port("zcash_p2p");
        info!("  Zcash P2P: {}", port);
        handles.push(tokio::spawn(crate::protocols::zcash_p2p::run_zcash_p2p_honeypot(bind.clone(), port, state.clone())));
    }
    // Cardano Wallet
    if config.is_protocol_enabled("cardano_wallet") {
        let port = config.get_port("cardano_wallet");
        info!("  Cardano Wallet: {}", port);
        handles.push(tokio::spawn(crate::protocols::cardano_wallet::run_cardano_wallet_honeypot(bind.clone(), port, state.clone())));
    }
    // Monero P2P
    if config.is_protocol_enabled("monero_p2p") {
        let port = config.get_port("monero_p2p");
        info!("  Monero P2P: {}", port);
        handles.push(tokio::spawn(crate::protocols::monero_p2p::run_monero_p2p_honeypot(bind.clone(), port, state.clone())));
    }
    // Solana RPC
    if config.is_protocol_enabled("solana_rpc") {
        let port = config.get_port("solana_rpc");
        info!("  Solana RPC: {}", port);
        handles.push(tokio::spawn(crate::protocols::solana_rpc::run_solana_rpc_honeypot(bind.clone(), port, state.clone())));
    }
    // Management API
    if config.is_protocol_enabled("management") {
        let port = config.get_port("management");
        info!("  Management API: {}", port);
        handles.push(tokio::spawn(crate::mgmt::run_mgmt_api(bind.clone(), port, state.clone())));
    }

    // Wait for shutdown signal
    signal::ctrl_c().await?;
    info!("Shutting down...");

    // Abort all handles
    for handle in handles {
        handle.abort();
    }

    Ok(())
}