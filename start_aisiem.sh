#!/usr/bin/env bash
# AISIEM Master Services Unified Launcher

echo "========================================="
echo "   Starting AISIEM Master SOC Services   "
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

# Trap exit signals to kill background processes cleanly
cleanup() {
    echo ""
    echo "[*] Shutting down AISIEM Host Services..."
    kill $RECEIVER_PID 2>/dev/null
    kill $STREAMLIT_PID 2>/dev/null
    echo "[+] Shutdown complete."
    exit 0
}

trap cleanup INT TERM EXIT

# Keep script running to monitor children
wait
