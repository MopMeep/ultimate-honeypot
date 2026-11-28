// Config module tests

use std::fs;
use tempfile::tempdir;
use ultimate_honeypot::config::HoneypotConfig;

fn write_config(content: &str) -> String {
    let dir = tempdir().unwrap();
    let file_path = dir.path().join("config.toml");
    fs::write(&file_path, content).unwrap();
    // Keep the temp dir alive by leaking it (for test purposes)
    std::mem::forget(dir);
    file_path.to_str().unwrap().to_string()
}

#[test]
fn test_default_config_loads() {
    let config = HoneypotConfig::load(None).expect("Failed to load default config");

    assert_eq!(config.server.bind, "0.0.0.0");
    assert_eq!(config.server.log_level, "info");
    assert_eq!(config.ports.http, 80);
    assert_eq!(config.ports.https, 443);
    assert_eq!(config.ports.ssh, 22);
    assert_eq!(config.ports.management, 8080);
    assert_eq!(config.resources.cpu_percent, 30);
    assert_eq!(config.resources.memory_mb, 200);
}

#[test]
fn test_all_protocols_enabled_by_default() {
    let config = HoneypotConfig::load(None).expect("Failed to load default config");

    let protocols = [
        "http",
        "https",
        "ssh",
        "ftp",
        "telnet",
        "smtp",
        "pop3",
        "imap",
        "mysql",
        "postgres",
        "redis",
        "mongodb",
        "smb",
        "rdp",
        "mssql",
        "memcached",
        "elasticsearch",
        "vnc",
        "bitcoin_p2p",
        "bitcoin_rpc",
        "ethereum_p2p",
        "ethereum_rpc",
        "zcash_p2p",
        "cardano_wallet",
        "monero_p2p",
        "solana_rpc",
        "management",
    ];

    for proto in protocols {
        assert!(
            config.is_protocol_enabled(proto),
            "Protocol {} should be enabled by default",
            proto
        );
    }
}

#[test]
fn test_custom_config_file() {
    let config_path = write_config(
        r#"
[server]
bind = "127.0.0.1"
log_level = "debug"

[ports]
http = 8080
ssh = 2222
management = 9090

[protocols]
http = true
ssh = false
ftp = false
"#,
    );

    let config = HoneypotConfig::load(Some(&config_path)).unwrap();

    assert_eq!(config.server.bind, "127.0.0.1");
    assert_eq!(config.server.log_level, "debug");
    assert_eq!(config.ports.http, 8080);
    assert_eq!(config.ports.ssh, 2222);
    assert_eq!(config.ports.management, 9090);
    assert!(config.is_protocol_enabled("http"));
    assert!(!config.is_protocol_enabled("ssh"));
    assert!(!config.is_protocol_enabled("ftp"));
    // Others should use defaults
    assert!(config.is_protocol_enabled("https"));
    assert_eq!(config.ports.https, 443);
}

#[test]
fn test_get_port_returns_correct_values() {
    let config = HoneypotConfig::load(None).unwrap();

    assert_eq!(config.get_port("http"), 80);
    assert_eq!(config.get_port("ssh"), 22);
    assert_eq!(config.get_port("bitcoin_p2p"), 8333);
    assert_eq!(config.get_port("ethereum_rpc"), 8545);
    assert_eq!(config.get_port("management"), 8080);
    assert_eq!(config.get_port("unknown"), 0);
}

#[test]
fn test_protocols_can_be_disabled() {
    let config_path = write_config(
        r#"
[protocols]
http = false
https = false
ssh = false
management = false
"#,
    );

    let config = HoneypotConfig::load(Some(&config_path)).unwrap();

    assert!(!config.is_protocol_enabled("http"));
    assert!(!config.is_protocol_enabled("https"));
    assert!(!config.is_protocol_enabled("ssh"));
    assert!(!config.is_protocol_enabled("management"));
}
