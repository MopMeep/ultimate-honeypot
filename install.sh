#!/bin/bash
# Ultimate Honeypot Installer

set -euo pipefail

echo "=== Ultimate Honeypot Installer ==="

# Detect install method
if command -v docker &> /dev/null && command -v docker-compose &> /dev/null; then
    echo "Docker detected. Installing via Docker Compose..."
    
    # Build and start
    docker-compose up -d --build
    
    echo ""
    echo "=== Installation Complete ==="
    echo "Honeypot running in Docker container"
    echo ""
    echo "Commands:"
    echo "  View logs:    docker-compose logs -f"
    echo "  Stats:        curl http://localhost:8080/stats"
    echo "  Events:       curl http://localhost:8080/events"
    echo "  Stop:         docker-compose down"
    echo "  Resource usage: docker stats ultimate-honeypot"
    
elif command -v systemctl &> /dev/null; then
    echo "Systemd detected. Installing as system service..."
    
    # Create user
    if ! id "honeypot" &>/dev/null; then
        sudo useradd -r -s /bin/false honeypot
        echo "Created user 'honeypot'"
    fi
    
    # Install binary
    if [[ -f "target/release/ultimate-honeypot" ]]; then
        sudo cp target/release/ultimate-honeypot /usr/local/bin/
    else
        echo "Error: Binary not found. Run 'cargo build --release' first."
        exit 1
    fi
    
    # Install fake responses
    sudo mkdir -p /opt/honeypot
    sudo cp -r fake /opt/honeypot/
    sudo chown -R honeypot:honeypot /opt/honeypot
    
    # Install systemd service
    sudo cp ultimate-honeypot.service /etc/systemd/system/
    sudo systemctl daemon-reload
    sudo systemctl enable --now ultimate-honeypot
    
    echo ""
    echo "=== Installation Complete ==="
    echo "Honeypot running as systemd service"
    echo ""
    echo "Commands:"
    echo "  Status:       sudo systemctl status ultimate-honeypot"
    echo "  Logs:         sudo journalctl -u ultimate-honeypot -f"
    echo "  Stats:        curl http://localhost:8080/stats"
    echo "  Events:       curl http://localhost:8080/events"
    echo "  Restart:      sudo systemctl restart ultimate-honeypot"
    
else
    echo "Error: Neither Docker nor systemd detected."
    echo "Please install manually or use a supported platform."
    exit 1
fi
