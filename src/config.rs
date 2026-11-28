// Configuration module

use std::path::Path;

use anyhow::Result;
use config::{Config, Environment, File};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServerConfig {
    pub bind: String,
    pub log_level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortsConfig {
    pub http: u16,
    pub https: u16,
    pub ssh: u16,
    pub ftp: u16,
    pub telnet: u16,
    pub smtp: u16,
    pub pop3: u16,
    pub imap: u16,
    pub mysql: u16,
    pub postgres: u16,
    pub redis: u16,
    pub mongodb: u16,
    pub smb: u16,
    pub rdp: u16,
    pub mssql: u16,
    pub memcached: u16,
    pub elasticsearch: u16,
    pub vnc: u16,
    pub bitcoin_p2p: u16,
    pub bitcoin_rpc: u16,
    pub ethereum_p2p: u16,
    pub ethereum_rpc: u16,
    pub zcash_p2p: u16,
    pub cardano_wallet: u16,
    pub monero_p2p: u16,
    pub solana_rpc: u16,
    pub management: u16,
}

impl Default for PortsConfig {
    fn default() -> Self {
        Self {
            http: 80,
            https: 443,
            ssh: 22,
            ftp: 21,
            telnet: 23,
            smtp: 25,
            pop3: 110,
            imap: 143,
            mysql: 3306,
            postgres: 5432,
            redis: 6379,
            mongodb: 27017,
            smb: 445,
            rdp: 3389,
            mssql: 1433,
            memcached: 11211,
            elasticsearch: 9200,
            vnc: 5900,
            bitcoin_p2p: 8333,
            bitcoin_rpc: 8332,
            ethereum_p2p: 30303,
            ethereum_rpc: 8545,
            zcash_p2p: 8233,
            cardano_wallet: 8090,
            monero_p2p: 18080,
            solana_rpc: 8899,
            management: 8080,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProtocolsConfig {
    pub http: bool,
    pub https: bool,
    pub ssh: bool,
    pub ftp: bool,
    pub telnet: bool,
    pub smtp: bool,
    pub pop3: bool,
    pub imap: bool,
    pub mysql: bool,
    pub postgres: bool,
    pub redis: bool,
    pub mongodb: bool,
    pub smb: bool,
    pub rdp: bool,
    pub mssql: bool,
    pub memcached: bool,
    pub elasticsearch: bool,
    pub vnc: bool,
    pub bitcoin_p2p: bool,
    pub bitcoin_rpc: bool,
    pub ethereum_p2p: bool,
    pub ethereum_rpc: bool,
    pub zcash_p2p: bool,
    pub cardano_wallet: bool,
    pub monero_p2p: bool,
    pub solana_rpc: bool,
    pub management: bool,
}

impl Default for ProtocolsConfig {
    fn default() -> Self {
        Self {
            http: true,
            https: true,
            ssh: true,
            ftp: true,
            telnet: true,
            smtp: true,
            pop3: true,
            imap: true,
            mysql: true,
            postgres: true,
            redis: true,
            mongodb: true,
            smb: true,
            rdp: true,
            mssql: true,
            memcached: true,
            elasticsearch: true,
            vnc: true,
            bitcoin_p2p: true,
            bitcoin_rpc: true,
            ethereum_p2p: true,
            ethereum_rpc: true,
            zcash_p2p: true,
            cardano_wallet: true,
            monero_p2p: true,
            solana_rpc: true,
            management: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcesConfig {
    pub cpu_percent: u8,
    pub memory_mb: u32,
    pub max_events: u32,
}

impl Default for ResourcesConfig {
    fn default() -> Self {
        Self {
            cpu_percent: 30,
            memory_mb: 200,
            max_events: 100_000,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HoneypotConfig {
    pub server: ServerConfig,
    pub ports: PortsConfig,
    pub protocols: ProtocolsConfig,
    pub resources: ResourcesConfig,
}

impl HoneypotConfig {
    pub fn load(path: Option<&str>) -> Result<Self> {
        let mut builder = Config::builder()
            .set_default("server.bind", "::")?
            .set_default("server.log_level", "info")?
            .set_default("ports.http", 80u16)?
            .set_default("ports.https", 443u16)?
            .set_default("ports.ssh", 22u16)?
            .set_default("ports.ftp", 21u16)?
            .set_default("ports.telnet", 23u16)?
            .set_default("ports.smtp", 25u16)?
            .set_default("ports.pop3", 110u16)?
            .set_default("ports.imap", 143u16)?
            .set_default("ports.mysql", 3306u16)?
            .set_default("ports.postgres", 5432u16)?
            .set_default("ports.redis", 6379u16)?
            .set_default("ports.mongodb", 27017u16)?
            .set_default("ports.smb", 445u16)?
            .set_default("ports.rdp", 3389u16)?
            .set_default("ports.mssql", 1433u16)?
            .set_default("ports.memcached", 11211u16)?
            .set_default("ports.elasticsearch", 9200u16)?
            .set_default("ports.vnc", 5900u16)?
            .set_default("ports.bitcoin_p2p", 8333u16)?
            .set_default("ports.bitcoin_rpc", 8332u16)?
            .set_default("ports.ethereum_p2p", 30303u16)?
            .set_default("ports.ethereum_rpc", 8545u16)?
            .set_default("ports.zcash_p2p", 8233u16)?
            .set_default("ports.cardano_wallet", 8090u16)?
            .set_default("ports.monero_p2p", 18080u16)?
            .set_default("ports.solana_rpc", 8899u16)?
            .set_default("ports.management", 8080u16)?
            .set_default("protocols.http", true)?
            .set_default("protocols.https", true)?
            .set_default("protocols.ssh", true)?
            .set_default("protocols.ftp", true)?
            .set_default("protocols.telnet", true)?
            .set_default("protocols.smtp", true)?
            .set_default("protocols.pop3", true)?
            .set_default("protocols.imap", true)?
            .set_default("protocols.mysql", true)?
            .set_default("protocols.postgres", true)?
            .set_default("protocols.redis", true)?
            .set_default("protocols.mongodb", true)?
            .set_default("protocols.smb", true)?
            .set_default("protocols.rdp", true)?
            .set_default("protocols.mssql", true)?
            .set_default("protocols.memcached", true)?
            .set_default("protocols.elasticsearch", true)?
            .set_default("protocols.vnc", true)?
            .set_default("protocols.bitcoin_p2p", true)?
            .set_default("protocols.bitcoin_rpc", true)?
            .set_default("protocols.ethereum_p2p", true)?
            .set_default("protocols.ethereum_rpc", true)?
            .set_default("protocols.zcash_p2p", true)?
            .set_default("protocols.cardano_wallet", true)?
            .set_default("protocols.monero_p2p", true)?
            .set_default("protocols.solana_rpc", true)?
            .set_default("protocols.management", true)?
            .set_default("resources.cpu_percent", 30u8)?
            .set_default("resources.memory_mb", 200u32)?
            .set_default("resources.max_events", 100_000u32)?;

        if let Some(p) = path {
            if Path::new(p).exists() {
                builder = builder.add_source(File::with_name(p));
            }
        } else {
            // Try default locations
            for p in [
                "config.toml",
                "/etc/ultimate-honeypot/config.toml",
                "/etc/ultimate-honeypot.toml",
            ] {
                if Path::new(p).exists() {
                    builder = builder.add_source(File::with_name(p));
                    break;
                }
            }
        }

        // Environment variables override everything (prefix: HONEYPOT_)
        builder = builder.add_source(Environment::with_prefix("HONEYPOT").separator("_"));

        let config = builder.build()?;
        Ok(config.try_deserialize()?)
    }

    pub fn is_protocol_enabled(&self, name: &str) -> bool {
        match name {
            "http" => self.protocols.http,
            "https" => self.protocols.https,
            "ssh" => self.protocols.ssh,
            "ftp" => self.protocols.ftp,
            "telnet" => self.protocols.telnet,
            "smtp" => self.protocols.smtp,
            "pop3" => self.protocols.pop3,
            "imap" => self.protocols.imap,
            "mysql" => self.protocols.mysql,
            "postgres" => self.protocols.postgres,
            "redis" => self.protocols.redis,
            "mongodb" => self.protocols.mongodb,
            "smb" => self.protocols.smb,
            "rdp" => self.protocols.rdp,
            "mssql" => self.protocols.mssql,
            "memcached" => self.protocols.memcached,
            "elasticsearch" => self.protocols.elasticsearch,
            "vnc" => self.protocols.vnc,
            "bitcoin_p2p" => self.protocols.bitcoin_p2p,
            "bitcoin_rpc" => self.protocols.bitcoin_rpc,
            "ethereum_p2p" => self.protocols.ethereum_p2p,
            "ethereum_rpc" => self.protocols.ethereum_rpc,
            "zcash_p2p" => self.protocols.zcash_p2p,
            "cardano_wallet" => self.protocols.cardano_wallet,
            "monero_p2p" => self.protocols.monero_p2p,
            "solana_rpc" => self.protocols.solana_rpc,
            "management" => self.protocols.management,
            _ => false,
        }
    }

    pub fn get_port(&self, name: &str) -> u16 {
        match name {
            "http" => self.ports.http,
            "https" => self.ports.https,
            "ssh" => self.ports.ssh,
            "ftp" => self.ports.ftp,
            "telnet" => self.ports.telnet,
            "smtp" => self.ports.smtp,
            "pop3" => self.ports.pop3,
            "imap" => self.ports.imap,
            "mysql" => self.ports.mysql,
            "postgres" => self.ports.postgres,
            "redis" => self.ports.redis,
            "mongodb" => self.ports.mongodb,
            "smb" => self.ports.smb,
            "rdp" => self.ports.rdp,
            "mssql" => self.ports.mssql,
            "memcached" => self.ports.memcached,
            "elasticsearch" => self.ports.elasticsearch,
            "vnc" => self.ports.vnc,
            "bitcoin_p2p" => self.ports.bitcoin_p2p,
            "bitcoin_rpc" => self.ports.bitcoin_rpc,
            "ethereum_p2p" => self.ports.ethereum_p2p,
            "ethereum_rpc" => self.ports.ethereum_rpc,
            "zcash_p2p" => self.ports.zcash_p2p,
            "cardano_wallet" => self.ports.cardano_wallet,
            "monero_p2p" => self.ports.monero_p2p,
            "solana_rpc" => self.ports.solana_rpc,
            "management" => self.ports.management,
            _ => 0,
        }
    }
}
