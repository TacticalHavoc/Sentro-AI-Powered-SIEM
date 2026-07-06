#!/usr/bin/env bash

# AISIEM Device Agent Installer

echo "========================================="
echo "   AISIEM Device Agent Installer         "
echo "========================================="

# Detect workspace root or local path
SCRIPT_DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" &> /dev/null && pwd )"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"

# 1. Check for Python
if ! command -v python3 &> /dev/null; then
    echo "[-] Error: python3 is required but not installed. Aborting."
    exit 1
fi

# 2. Check for Virtual Environment or install dependencies
echo "[*] Installing Python dependencies..."
if [ -f "$PROJECT_ROOT/venv/bin/pip" ]; then
    "$PROJECT_ROOT/venv/bin/pip" install websockets python-dotenv
else
    pip install websockets python-dotenv
fi

# 3. Create simulated logging directory
mkdir -p "$PROJECT_ROOT/data"

# 4. Generate default config if not present
CONFIG_FILE="$SCRIPT_DIR/config.json"
if [ ! -f "$CONFIG_FILE" ]; then
    echo "[*] Creating default config.json..."
    cat <<EOF > "$CONFIG_FILE"
{
  "device_id": "device-host-01",
  "hostname": "corporate-triage-node",
  "host_url": "ws://localhost:8765",
  "api_key": "aisiem-key-supersecret-2026",
  "log_file": "data/simulated_agent_logs.log",
  "heartbeat_interval": 15
}
EOF
fi

echo "[+] Installation successful!"
echo "To run the Device Agent, execute:"
if [ -f "$PROJECT_ROOT/venv/bin/python3" ]; then
    echo "  $PROJECT_ROOT/venv/bin/python3 \$SCRIPT_DIR/sender.py"
else
    echo "  python3 \$SCRIPT_DIR/sender.py"
fi
echo "========================================="

