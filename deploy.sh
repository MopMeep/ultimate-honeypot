#!/usr/bin/env bash
set -euo pipefail

# Ultimate Honeypot - Plug-and-play deployment script
# Usage: ./deploy.sh [options]
# Options:
#   --config FILE     Path to config.toml (default: ./config.toml)
#   --no-docker       Deploy without Docker (systemd)
#   --port MAP        Override port mapping (e.g. --port http=8080)
#   --list            List protocols and ports then exit
#   --help            Show this help

CONFIG_FILE="${CONFIG_FILE:-./config.toml}"
USE_DOCKER=true
LIST_ONLY=false
PORT_OVERRIDES=()

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

log() { echo -e "${GREEN}[+]${NC} $*"; }
warn() { echo -e "${YELLOW}[!]${NC} $*"; }
error() { echo -e "${RED}[x]${NC} $*"; }
info() { echo -e "${BLUE}[i]${NC} $*"; }

usage() {
    cat <<EOF
Ultimate Honeypot - Plug-and-play Deployment

Usage: $0 [options]

Options:
  --config FILE       Path to config.toml (default: ./config.toml)
  --no-docker         Deploy via systemd instead of Docker
  --port PROTO=PORT   Override port (e.g. --port http=8080 --port ssh=2222)
  --list              List all protocols and ports from config
  --help              Show this help

Examples:
  $0                           # Deploy with Docker using default config
  $0 --config /etc/honeypot.toml  # Use custom config
  $0 --no-docker               # Deploy via systemd (requires root)
  $0 --list                    # Show configured protocols
  $0 --port http=8080 --port ssh=2222  # Override ports

The script will:
  1. Check for required capabilities (CAP_NET_BIND_SERVICE for ports < 1024)
  2. Set capabilities on binary if needed
  3. Deploy via Docker (recommended) or systemd
  4. Verify deployment with health check
EOF
    exit 1
}

# Parse arguments
while [[ $# -gt 0 ]]; do
    case $1 in
        --config) CONFIG_FILE="$2"; shift 2 ;;
        --no-docker) USE_DOCKER=false; shift ;;
        --port) PORT_OVERRIDES+=("$2"); shift 2 ;;
        --list) LIST_ONLY=true; shift ;;
        --help) usage ;;
        *) error "Unknown option: $1"; usage ;;
    esac
done

# Get the script directory and project root
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# If running from /root or similar, check common locations
if [[ -f "${SCRIPT_DIR}/target/release/ultimate-honeypot" ]]; then
    PROJECT_ROOT="${SCRIPT_DIR}"
elif [[ -f "/tmp/ultimate-honeypot/target/release/ultimate-honeypot" ]]; then
    PROJECT_ROOT="/tmp/ultimate-honeypot"
elif [[ -f "./target/release/ultimate-honeypot" ]]; then
    PROJECT_ROOT="."
else
    PROJECT_ROOT="${SCRIPT_DIR}"
fi
BINARY="${PROJECT_ROOT}/target/release/ultimate-honeypot"

# Check if binary exists
check_binary() {
    if [[ ! -f "$BINARY" ]]; then
        warn "Binary not found at $BINARY"
        
        # If we're in Docker context, just use the image
        if [[ "$USE_DOCKER" == true ]]; then
            log "Using Docker image instead (no local binary needed)"
            return 0
        fi
        
        # Try to build if cargo is available
        if command -v cargo &>/dev/null; then
            log "Building binary..."
            cd "$PROJECT_ROOT" && cargo build --release
        else
            error "No binary found and no cargo available"
            info "Options:"
            info "  1. Build locally and copy binary: cargo build --release"
            info "  2. Use Docker deployment (--no-docker false, default)"
            info "  3. Pull pre-built image: docker pull mopmeep/ultimate-honeypot:latest"
            exit 1
        fi
    fi
    log "Found binary: $BINARY"
}

# Set CAP_NET_BIND_SERVICE for ports < 1024
set_capabilities() {
    if [[ $EUID -eq 0 ]]; then
        if ! getcap "$BINARY" 2>/dev/null | grep -q 'cap_net_bind_service'; then
            log "Setting CAP_NET_BIND_SERVICE on binary..."
            setcap 'cap_net_bind_service=+ep' "$BINARY"
        else
            log "CAP_NET_BIND_SERVICE already set"
        fi
    else
        warn "Not running as root - cannot set capabilities"
        warn "Ports < 1024 may fail to bind. Run with sudo or use Docker."
    fi
}

# Generate config with port overrides
generate_config() {
    local config="$1"
    local output="$2"
    
    if [[ ${#PORT_OVERRIDES[@]} -eq 0 ]]; then
        cp "$config" "$output"
        return
    fi
    
    # Use sed to apply port overrides
    cp "$config" "$output"
    for override in "${PORT_OVERRIDES[@]}"; do
        local proto="${override%=*}"
        local port="${override#*=}"
        # Convert proto to config key format (e.g. http -> http, bitcoin_p2p -> bitcoin_p2p)
        sed -i "s/^${proto} = .*/${proto} = ${port}/" "$output" || warn "Could not override $proto"
        log "Overrode $proto port to $port"
    done
}

# Deploy with Docker
deploy_docker() {
    local config="$1"
    local container_name="ultimate-honeypot"
    
    log "Deploying with Docker..."
    
    # Stop existing container
    docker stop "$container_name" 2>/dev/null || true
    docker rm "$container_name" 2>/dev/null || true
    
    # Config already has port overrides applied in main()
    local deploy_config="$config"
    
    # Use pre-built image from Docker Hub
    log "Pulling pre-built image from Docker Hub..."
    docker pull mopmeep/ultimate-honeypot:latest
    
    # Run container with proper capabilities
    docker run -d \
        --name "$container_name" \
        --network host \
        --cap-add=CAP_NET_BIND_SERVICE \
        --cpus=0.3 \
        --memory=200m \
        --restart=unless-stopped \
        -v "$(realpath "$deploy_config"):/config.toml:ro" \
        mopmeep/ultimate-honeypot:latest \
        --config /config.toml \
        --log-level info
    
    log "Container started: $container_name"
}

# Deploy via systemd
deploy_systemd() {
    local config="$1"
    local service_file="/etc/systemd/system/ultimate-honeypot.service"
    local binary_dest="/usr/local/bin/ultimate-honeypot"
    local config_dest="/etc/ultimate-honeypot/config.toml"
    
    log "Deploying via systemd..."
    
    # Copy binary (build if needed)
    if [[ ! -f "$BINARY" ]]; then
        if command -v cargo &>/dev/null; then
            log "Building binary..."
            cd "$PROJECT_ROOT" && cargo build --release
        else
            error "No binary found and no cargo available. Build locally and copy."
            exit 1
        fi
    fi
    
    cp "$BINARY" "$binary_dest"
    chmod 755 "$binary_dest"
    
    # Copy config
    mkdir -p "$(dirname "$config_dest")"
    cp "$config" "$config_dest"
    
    # Create systemd service
    cat > "$service_file" <<'EOF'
[Unit]
Description=Ultimate Honeypot - Multi-protocol honeypot
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=honeypot
Group=honeypot
ExecStart=/usr/local/bin/ultimate-honeypot --config /etc/ultimate-honeypot/config.toml
Restart=on-failure
RestartSec=5
StartLimitIntervalSec=60
StartLimitBurst=3
StandardOutput=journal
StandardError=journal
SyslogIdentifier=ultimate-honeypot

# Resource limits
CPUQuota=30%
MemoryLimit=200M
MemorySwapMax=0

# Security hardening
NoNewPrivileges=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectSystem=strict
ProtectHome=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
RestrictRealtime=yes
RemoveIPC=yes

# Allow binding to ports < 1024
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE

[Install]
WantedBy=multi-user.target
EOF
    
    # Create honeypot user if not exists
    id -u honeypot &>/dev/null || useradd -r -s /bin/false honeypot
    
    # Set capabilities on binary
    setcap 'cap_net_bind_service=+ep' "$binary_dest" || warn "Could not set capabilities"
    
    systemctl daemon-reload
    systemctl enable --now ultimate-honeypot
    
    log "Systemd service installed and started"
}

# Verify deployment
verify_deployment() {
    local config="$1"
    local mgmt_port
    mgmt_port=$(grep '^management' "$config" | sed 's/.*= *//' | tr -d ' ')
    mgmt_port="${mgmt_port:-8080}"
    
    log "Waiting for services to start..."
    sleep 10
    
    local health_url="http://127.0.0.1:${mgmt_port}/health"
    log "Testing health check at: $health_url"
    local retries=10
    for i in $(seq 1 $retries); do
        if curl -sf "$health_url" &>/dev/null; then
            log "Health check passed!"
            curl -s "http://127.0.0.1:${mgmt_port}/stats" | python3 -m json.tool 2>/dev/null || curl -s "http://127.0.0.1:${mgmt_port}/stats"
            return 0
        fi
        log "Attempt $i failed, retrying..."
        sleep 2
    done
    
    warn "Health check failed after ${retries} retries - services may still be starting"
    warn "Check logs: $([ "$USE_DOCKER" == true ] && echo "docker logs ultimate-honeypot -f" || echo "journalctl -u ultimate-honeypot -f")"
    return 1
}

# List protocols from config
list_protocols() {
    local config="$1"
    info "Configured protocols:"
    grep -E '^(http|https|ssh|ftp|telnet|smtp|pop3|imap|mysql|postgres|redis|mongodb|smb|rdp|mssql|memcached|elasticsearch|vnc|bitcoin_p2p|bitcoin_rpc|ethereum_p2p|ethereum_rpc|zcash_p2p|cardano_wallet|monero_p2p|solana_rpc|management) *= *' "$config" | while IFS='=' read -r proto port; do
        proto=$(echo "$proto" | xargs)
        port=$(echo "$port" | xargs)
        printf "  %-20s %s\n" "$proto:" "$port"
    done
    echo
    info "Resource limits:"
    grep -E '^(cpu_percent|memory_mb) *= *' "$config" | while IFS='=' read -r key val; do
        printf "  %-15s %s\n" "$key:" "$(echo "$val" | xargs)"
    done
}

# Main
main() {
    log "=== Ultimate Honeypot Deployment ==="
    
    if [[ ! -f "$CONFIG_FILE" ]]; then
        error "Config file not found: $CONFIG_FILE"
        exit 1
    fi
    log "Using config: $CONFIG_FILE"
    
    if [[ "$LIST_ONLY" == true ]]; then
        list_protocols "$CONFIG_FILE"
        exit 0
    fi
    
    check_binary
    
    # Generate config with overrides
    DEPLOY_CONFIG="/tmp/honeypot-deploy-config.toml"
    generate_config "$CONFIG_FILE" "$DEPLOY_CONFIG"
    
    if [[ "$USE_DOCKER" == true ]]; then
        deploy_docker "$DEPLOY_CONFIG"
    else
        if [[ $EUID -ne 0 ]]; then
            error "Systemd deployment requires root (sudo)"
            exit 1
        fi
        deploy_systemd "$DEPLOY_CONFIG"
    fi
    
    verify_deployment "$DEPLOY_CONFIG"
    
    log "=== Deployment Complete ==="
    info "Config: $DEPLOY_CONFIG"
    info "Management API: http://localhost:$(grep '^management' "$DEPLOY_CONFIG" | sed 's/.*= *//' | tr -d ' ')/stats"
    info "Logs: $([ "$USE_DOCKER" == true ] && echo "docker logs ultimate-honeypot -f" || echo "journalctl -u ultimate-honeypot -f")"
}

main "$@"