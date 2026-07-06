#!/usr/bin/env bash
# Sentro Master Services Unified Launcher

echo "========================================="
echo "   Starting Sentro Master SOC Services   "
echo "========================================="

# 1. Start WebSocket receiver in the background
./venv/bin/python3 host/receiver.py &
RECEIVER_PID=$!
echo "[+] Ingestion Receiver started (PID: $RECEIVER_PID)"

# 2. Start Streamlit Console in the background
./venv/bin/streamlit run dashboard/app.py --server.port=8501 --server.address=0.0.0.0 &
STREAMLIT_PID=$!
echo "[+] Streamlit Dashboard started (PID: $STREAMLIT_PID)"
echo "-----------------------------------------"
echo "Analyst Panel: http://localhost:8501"
echo "Press Ctrl+C to stop all host services cleanly."
echo "========================================="

# Clean shutdown trap
cleanup() {
    echo ""
    echo "[*] Shutting down Sentro Host Services..."
    kill $RECEIVER_PID 2>/dev/null
    kill $STREAMLIT_PID 2>/dev/null
    # Kill any background agent processes if they are running locally
    pkill -f "agent/sender.py" 2>/dev/null || true
    wait $RECEIVER_PID 2>/dev/null
    wait $STREAMLIT_PID 2>/dev/null
    echo "[+] Shutdown complete."
    exit 0
}

trap cleanup SIGINT SIGTERM

# Keep script running to monitor children
wait
