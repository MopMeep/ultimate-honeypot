# Ultimate Honeypot

Multi-protocol honeypot written in Rust (Axum + Tokio + russh) that listens on 25 protocols and logs all interactions.

## Supported Protocols (25)

| Port | Protocol | Features |
|------|----------|----------|
| 21 | FTP | Banner, USER/PASS capture, fake directory listing |
| 22 | SSH | Password & publickey auth, command logging |
| 23 | Telnet | Login/password prompts |
| 25 | SMTP | EHLO, AUTH, MAIL FROM, RCPT TO, DATA |
| 80 | HTTP | Fake responses for wp-admin, .env, .git, docker, etc. |
| 110 | POP3 | USER/PASS capture |
| 143 | IMAP | LOGIN capture |
| 443 | HTTPS | Same as HTTP (self-signed) |
| 445 | SMB | Negotiate, session setup |
| 1433 | MSSQL | TDS login packet capture |
| 3306 | MySQL | Handshake, auth packet capture |
| 3389 | RDP | X.224 connection request |
| 5432 | PostgreSQL | Startup, auth capture |
| 5900 | VNC | RFB protocol handshake |
| 6379 | Redis | PING, AUTH capture |
| 8080 | HTTP (default) | Configurable |
| 8090 | Cardano Wallet | Bearer token auth |
| 8233 | Zcash P2P | Version handshake |
| 8332 | Bitcoin RPC | JSON-RPC auth |
| 8333 | Bitcoin P2P | Version, addr, inv |
| 8443 | HTTPS (default) | Configurable |
| 8545 | Ethereum RPC | JSON-RPC methods |
| 8899 | Solana RPC | JSON-RPC methods |
| 9090 | Management API | `/stats`, `/events`, `/health` |
| 9200 | Elasticsearch | HTTP JSON API |
| 11211 | Memcached | SET/GET/STATS commands |
| 18080 | Monero P2P | LEVIN handshake |
| 27017 | MongoDB | Wire protocol capture |
| 30303 | Ethereum P2P | DevP2P handshake |

All protocols enabled by default. Disable individually in `config.toml`.

## Quick Start (Plug-and-Play)

### Minimal Single Command (Docker) — **No Config File Needed**

```bash
# Pull and run - uses all built-in defaults!
docker run -d --name honeypot --network host \
  --cpus=0.3 --memory=200m --restart=unless-stopped \
  mopmeep/ultimate-honeypot:latest
```

**That's it.** The binary has all 25 protocols with standard ports enabled by default. No config file, no volume mounts, no env vars required.

### Minimal Docker Compose

```bash
# Uses docker-compose.yml (zero config)
docker-compose up -d

# View logs
docker-compose logs -f

# Check stats (management API on port 8080 by default)
curl http://localhost:8080/stats
```

### Full-Featured Docker Compose (All Options Exposed)

```bash
# Uses docker-compose.full.yml - shows all available options
docker-compose -f docker-compose.full.yml up -d

# Customize via environment variables (see docker-compose.full.yml)
# No config file needed - env vars override built-in defaults
```

### Systemd (Direct on Host)

```bash
# Requires: cargo build --release (or download release binary)
sudo useradd -r -s /bin/false honeypot
sudo cp target/release/ultimate-honeypot /usr/local/bin/
sudo mkdir -p /opt/honeypot/fake
sudo cp -r fake/* /opt/honeypot/fake/
sudo cp ultimate-honeypot.service /etc/systemd/system/
sudo setcap 'cap_net_bind_service=+ep' /usr/local/bin/ultimate-honeypot
sudo systemctl daemon-reload
sudo systemctl enable --now ultimate-honeypot
```

## Resource Limits

| Resource | Limit | Enforcement |
|----------|-------|-------------|
| CPU | 0.3 cores (30%) | Docker: `cpus: '0.3'` / systemd: `CPUQuota=30%` |
| RAM | 200 MB | Docker: `memory: 200M` / systemd: `MemoryLimit=200M` |

Base RSS ~15-20 MB + Tokio runtime. All listeners active: ~100-150 MB.

## Management API (Default: 9090)

```bash
# Stats
curl http://localhost:9090/stats

# All events (with captured credentials)
curl http://localhost:9090/events

# Health check
curl http://localhost:9090/health
```

Example stats output:
```json
{
  "uptime_seconds": 3600,
  "total_events": 1247,
  "credentials_captured": 89,
  "by_protocol": {
    "SSH": 892,
    "HTTP": 234,
    "FTP": 67,
    "TELNET": 31,
    "SMTP": 23,
    "BITCOIN_RPC": 12,
    "ETHEREUM_RPC": 8
  },
  "top_ips": [
    ["185.129.61.2", 445],
    ["203.0.113.42", 123]
  ]
}
```

## Configuration

```toml
# config.toml - all protocols with default ports
[ports]
http = 8080
https = 8443
ssh = 22
ftp = 21
telnet = 23
smtp = 25
pop3 = 110
imap = 143
mysql = 3306
postgres = 5432
redis = 6379
mongodb = 27017
smb = 445
rdp = 3389
mssql = 1433
memcached = 11211
elasticsearch = 9200
vnc = 5900
bitcoin_p2p = 8333
bitcoin_rpc = 8332
ethereum_p2p = 30303
ethereum_rpc = 8545
zcash_p2p = 8233
cardano_wallet = 8090
monero_p2p = 18080
solana_rpc = 8899
management = 9090

[protocols]
# Set to false to disable specific protocols
http = true
https = true
ssh = true
# ... all 25 protocols

[resources]
cpu_percent = 30
memory_mb = 200
```

Override ports at runtime:
```bash
docker run ... mopmeep/ultimate-honeypot:latest --config /config.toml --port ssh=2222 --port http=8080
```

## Fake HTTP Responses (OPSEC-Hardened)

The honeypot serves realistic fake content for common scanner targets — **no "fake"/"example"/"dummy" strings**:

- `/wp-admin/` → WordPress admin panel
- `/wp-login.php` → WordPress login
- `/.env` → Laravel-style .env with realistic keys
- `/config.json` → Database/Redis/AWS config
- `/.git/config` → Git remote config
- `/docker-compose.yml` → Docker stack with secrets
- `/.aws/credentials` → AWS profiles
- `/.ssh/id_rsa` → Private key
- `/bitcoin.conf` → Bitcoin RPC config
- `/wallet.dat` → Simulated wallet file

Add more in `fake/` directory — auto-served at matching paths.

## Monitoring

```bash
# Docker resource usage
docker stats honeypot

# Live logs
docker logs honeypot -f

# Network connections (all 25 ports)
ss -tulpn | grep ultimate-honeypot

# Test a protocol
echo -e "USER test\r\nPASS secret\r\nQUIT\r\n" | nc -w 3 localhost 21
```

## Customization

Edit `src/protocols/` to:
- Add new protocols (modular, ~50 lines each)
- Modify fake responses in `fake/`
- Change credential extraction logic
- Add alerting (webhook, email, etc.)

## Security Hardening

- Runs as non-root user `honeypot` (UID 1000)
- `CAP_NET_BIND_SERVICE` for ports < 1024
- Read-only filesystem (except tmpfs `/tmp`, `/var/run`)
- All capabilities dropped except NET_BIND_SERVICE
- No swap (`MemorySwapMax=0`)
- Seccomp, AppArmor profiles available

## License

MIT