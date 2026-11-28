# Build stage - use local binary
FROM debian:12-slim AS builder

WORKDIR /app

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config libssl-dev libclang-dev clang \
    && rm -rf /var/lib/apt/lists/*

# Copy source and build locally (binary will be copied from host)
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
COPY fake ./fake

# Runtime stage
FROM debian:12-slim AS runtime

# Install runtime dependencies only
RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates libssl3 \
    && rm -rf /var/lib/apt/lists/*

# Create non-root user
RUN useradd -r -u 1000 -s /bin/false honeypot

WORKDIR /app

# Copy binary (built locally)
COPY target/release/ultimate-honeypot /usr/local/bin/

# Copy fake responses
COPY fake ./fake

# Copy default config
COPY config.toml /config.toml

# Copy deploy script
COPY deploy.sh /usr/local/bin/deploy-honeypot
RUN chmod +x /usr/local/bin/deploy-honeypot

# Install libcap2-bin for setcap, then set CAP_NET_BIND_SERVICE on binary for ports < 1024
RUN apt-get update && apt-get install -y --no-install-recommends libcap2-bin \
    && setcap 'cap_net_bind_service=+ep' /usr/local/bin/ultimate-honeypot \
    && apt-get remove -y libcap2-bin \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

# Run as non-root (with CAP_NET_BIND_SERVICE for ports < 1024)
USER honeypot

EXPOSE 21 22 23 25 80 110 143 443 3306 5432 6379 8080 27017 445 3389 1433 11211 9200 5900 8333 8332 30303 8545 8233 8090 18080 8899

# Default config - can be overridden
ENV BIND=0.0.0.0 \
    HTTP_PORT=80 \
    HTTPS_PORT=443 \
    SSH_PORT=22 \
    FTP_PORT=21 \
    TELNET_PORT=23 \
    SMTP_PORT=25 \
    POP3_PORT=110 \
    IMAP_PORT=143 \
    MYSQL_PORT=3306 \
    POSTGRES_PORT=5432 \
    REDIS_PORT=6379 \
    MONGO_PORT=27017 \
    SMB_PORT=445 \
    RDP_PORT=3389 \
    MSSQL_PORT=1433 \
    MEMCACHED_PORT=11211 \
    ELASTICSEARCH_PORT=9200 \
    VNC_PORT=5900 \
    BITCOIN_P2P_PORT=8333 \
    BITCOIN_RPC_PORT=8332 \
    ETHEREUM_P2P_PORT=30303 \
    ETHEREUM_RPC_PORT=8545 \
    ZCASH_P2P_PORT=8233 \
    CARDANO_WALLET_PORT=8090 \
    MONERO_P2P_PORT=18080 \
    SOLANA_RPC_PORT=8899 \
    MGMT_PORT=8080 \
    LOG_LEVEL=info

ENTRYPOINT ["ultimate-honeypot"]
CMD ["--config", "/config.toml"]