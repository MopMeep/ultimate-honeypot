// Ultimate Honeypot - Multi-protocol honeypot (SSH, FTP, Telnet, HTTP, SMTP, SMB, RDP, MSSQL, Memcached, Elasticsearch, VNC, etc.)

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

use crate::state::HoneypotState;

#[derive(Parser, Debug)]
#[command(name = "ultimate-honeypot", version, about = "Multi-protocol honeypot")]
struct Args {
    #[arg(long, default_value = "0.0.0.0")]
    bind: String,

    #[arg(long, default_value = "80")]
    http_port: u16,

    #[arg(long, default_value = "443")]
    https_port: u16,

    #[arg(long, default_value = "22")]
    ssh_port: u16,

    #[arg(long, default_value = "21")]
    ftp_port: u16,

    #[arg(long, default_value = "23")]
    telnet_port: u16,

    #[arg(long, default_value = "25")]
    smtp_port: u16,

    #[arg(long, default_value = "110")]
    pop3_port: u16,

    #[arg(long, default_value = "143")]
    imap_port: u16,

    #[arg(long, default_value = "3306")]
    mysql_port: u16,

    #[arg(long, default_value = "5432")]
    postgres_port: u16,

    #[arg(long, default_value = "6379")]
    redis_port: u16,

    #[arg(long, default_value = "27017")]
    mongo_port: u16,

    #[arg(long, default_value = "445")]
    smb_port: u16,

    #[arg(long, default_value = "3389")]
    rdp_port: u16,

    #[arg(long, default_value = "1433")]
    mssql_port: u16,

    #[arg(long, default_value = "11211")]
    memcached_port: u16,

    #[arg(long, default_value = "9200")]
    elasticsearch_port: u16,

    #[arg(long, default_value = "5900")]
    vnc_port: u16,

    #[arg(long, default_value = "8080")]
    mgmt_port: u16,

    #[arg(long, default_value = "info")]
    log_level: String,
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();

    tracing_subscriber::fmt()
        .with_env_filter(&args.log_level)
        .init();

    let state = Arc::new(HoneypotState::new());

    info!("Starting Ultimate Honeypot on {}", args.bind);
    info!("  HTTP:        {}", args.http_port);
    info!("  HTTPS:       {}", args.https_port);
    info!("  SSH:         {}", args.ssh_port);
    info!("  FTP:         {}", args.ftp_port);
    info!("  Telnet:      {}", args.telnet_port);
    info!("  SMTP:        {}", args.smtp_port);
    info!("  POP3:        {}", args.pop3_port);
    info!("  IMAP:        {}", args.imap_port);
    info!("  MySQL:       {}", args.mysql_port);
    info!("  PostgreSQL:  {}", args.postgres_port);
    info!("  Redis:       {}", args.redis_port);
    info!("  MongoDB:     {}", args.mongo_port);
    info!("  SMB:         {}", args.smb_port);
    info!("  RDP:         {}", args.rdp_port);
    info!("  MSSQL:       {}", args.mssql_port);
    info!("  Memcached:   {}", args.memcached_port);
    info!("  Elasticsearch: {}", args.elasticsearch_port);
    info!("  VNC:         {}", args.vnc_port);
    info!("  Management:  {}", args.mgmt_port);

    // Spawn all honeypot services
    let handles = vec![
        // HTTP
        tokio::spawn(crate::http::run_http_honeypot(
            args.bind.clone(), args.http_port, state.clone()
        )),
        // HTTPS
        tokio::spawn(crate::http::run_https_honeypot(
            args.bind.clone(), args.https_port, state.clone()
        )),
        // SSH
        tokio::spawn(crate::protocols::ssh::run_ssh_honeypot(
            args.bind.clone(), args.ssh_port, state.clone()
        )),
        // FTP
        tokio::spawn(crate::protocols::ftp::run_ftp_honeypot(
            args.bind.clone(), args.ftp_port, state.clone()
        )),
        // Telnet
        tokio::spawn(crate::protocols::telnet::run_telnet_honeypot(
            args.bind.clone(), args.telnet_port, state.clone()
        )),
        // SMTP
        tokio::spawn(crate::protocols::smtp::run_smtp_honeypot(
            args.bind.clone(), args.smtp_port, state.clone()
        )),
        // POP3
        tokio::spawn(crate::protocols::pop3::run_pop3_honeypot(
            args.bind.clone(), args.pop3_port, state.clone()
        )),
        // IMAP
        tokio::spawn(crate::protocols::imap::run_imap_honeypot(
            args.bind.clone(), args.imap_port, state.clone()
        )),
        // MySQL
        tokio::spawn(crate::protocols::mysql::run_mysql_honeypot(
            args.bind.clone(), args.mysql_port, state.clone()
        )),
        // PostgreSQL
        tokio::spawn(crate::protocols::postgres::run_postgres_honeypot(
            args.bind.clone(), args.postgres_port, state.clone()
        )),
        // Redis
        tokio::spawn(crate::protocols::redis::run_redis_honeypot(
            args.bind.clone(), args.redis_port, state.clone()
        )),
        // MongoDB
        tokio::spawn(crate::protocols::mongodb::run_mongo_honeypot(
            args.bind.clone(), args.mongo_port, state.clone()
        )),
        // SMB
        tokio::spawn(crate::protocols::smb::run_smb_honeypot(
            args.bind.clone(), args.smb_port, state.clone()
        )),
        // RDP
        tokio::spawn(crate::protocols::rdp::run_rdp_honeypot(
            args.bind.clone(), args.rdp_port, state.clone()
        )),
        // MSSQL
        tokio::spawn(crate::protocols::mssql::run_mssql_honeypot(
            args.bind.clone(), args.mssql_port, state.clone()
        )),
        // Memcached
        tokio::spawn(crate::protocols::memcached::run_memcached_honeypot(
            args.bind.clone(), args.memcached_port, state.clone()
        )),
        // Elasticsearch
        tokio::spawn(crate::protocols::elasticsearch::run_elasticsearch_honeypot(
            args.bind.clone(), args.elasticsearch_port, state.clone()
        )),
        // VNC
        tokio::spawn(crate::protocols::vnc::run_vnc_honeypot(
            args.bind.clone(), args.vnc_port, state.clone()
        )),
        // Management API
        tokio::spawn(crate::mgmt::run_mgmt_api(
            args.bind.clone(), args.mgmt_port, state.clone()
        )),
    ];

    // Wait for shutdown signal
    signal::ctrl_c().await?;
    info!("Shutting down...");

    // Abort all handles
    for handle in handles {
        handle.abort();
    }

    Ok(())
}