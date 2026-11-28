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

# Install libcap2-bin for setcap, then set CAP_NET_BIND_SERVICE on binary for ports < 1024
RUN apt-get update && apt-get install -y --no-install-recommends libcap2-bin \
    && setcap 'cap_net_bind_service=+ep' /usr/local/bin/ultimate-honeypot \
    && apt-get remove -y libcap2-bin \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/*

# Run as non-root (with CAP_NET_BIND_SERVICE for ports < 1024)
USER honeypot

EXPOSE 21 22 23 25 80 110 143 443 3306 5432 6379 8080 27017 445 3389 1433 11211 9200 5900 8333 8332 30303 8545 8233 8090 18080 8899

# Default config - can be overridden via env vars (see docker-compose.yml)
ENV HONEYPOT_SERVER_BIND=:: \
    HONEYPOT_SERVER_LOG_LEVEL=info \
    HONEYPOT_RESOURCES_MAX_EVENTS=100000

# Minimal entrypoint - config is optional, defaults built into binary
ENTRYPOINT ["ultimate-honeypot"]
CMD []