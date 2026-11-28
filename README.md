# Ultimate Honeypot

Multi-protocol honeypot written in Rust (Axum + Tokio + russh) that listens on common ports and logs all interactions.

## Supported Protocols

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
| 3306 | MySQL | Handshake, auth packet capture |
| 5432 | PostgreSQL | Startup, auth capture |
| 6379 | Redis | PING, AUTH capture |
| 27017 | MongoDB | Wire protocol capture |
| 8080 | Management | `/stats`, `/events`, `/health` |

## Quick Start

### Docker (Recommended)

```bash
# Build and run
docker-compose up -d --build

# View logs
docker-compose logs -f

# Check stats
curl http://localhost:8080/stats

# View events
curl http://localhost:8080/events
```

### Systemd (Direct on Host)

```bash
# Create user
sudo useradd -r -s /bin/false honeypot

# Install binary
sudo cp target/release/ultimate-honeypot /usr/local/bin/
sudo mkdir -p /opt/honeypot/fake
sudo cp -r fake/* /opt/honeypot/fake/

# Install service
sudo cp ultimate-honeypot.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ultimate-honeypot

# Check status
sudo systemctl status ultimate-honeypot
sudo journalctl -u ultimate-honeypot -f
```

## Resource Limits

| Resource | Limit | How it's enforced |
|----------|-------|-------------------|
| CPU | 0.3 cores (30%) | Docker: `cpus: '0.3'` / systemd: `CPUQuota=30%` |
| RAM | 200 MB | Docker: `memory: 200M` / systemd: `MemoryLimit=200M` |

The binary itself uses ~15-20 MB base + Tokio runtime. With all listeners active, expect ~100-150 MB RSS.

## Management API

```bash
# Stats
curl http://localhost:8080/stats

# All events
curl http://localhost:8080/events

# Health check
curl http://localhost:8080/health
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
    "SMTP": 23
  },
  "top_ips": [
    ["185.129.61.2", 445],
    ["203.0.113.42", 123]
  ]
}
```

## Fake HTTP Responses

The honeypot serves realistic fake content for common scanner targets:

- `/wp-admin/` → WordPress admin panel
- `/wp-login.php` → WordPress login
- `/.env` → Laravel-style .env with realistic keys
- `/config.json` → Database/Redis/AWS config
- `/.git/config` → Git remote config
- `/docker-compose.yml` → Docker stack with secrets
- `/.aws/credentials` → AWS profiles
- `/.ssh/id_rsa` → Private key

Add more in `fake/` directory.

## Monitoring

```bash
# Docker resource usage
docker stats ultimate-honeypot

# systemd resource usage
systemctl status ultimate-honeypot
journalctl -u ultimate-honeypot --since "1 hour ago"

# Network connections
ss -tulpn | grep -E '(21|22|23|25|80|110|143|443|3306|5432|6379|27017|8080)'
```

## Customization

Edit `src/main.rs` to:
- Add new protocols
- Modify fake responses
- Change credential extraction logic
- Add alerting (webhook, email, etc.)

## Security Notes

- Runs as non-root user `honeypot`
- Uses `CAP_NET_BIND_SERVICE` for ports < 1024
- Read-only filesystem (except tmpfs)
- All capabilities dropped except NET_BIND_SERVICE
- No swap allowed

## License

MIT
