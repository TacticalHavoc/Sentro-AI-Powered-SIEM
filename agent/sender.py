import asyncio
import json
import os
import sys
import threading
import time
import websockets
from typing import Dict, Any

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

try:
    from agent.collector import tail_log_file, collect_system_metrics
except ModuleNotFoundError:
    sys.path.append(os.path.dirname(__file__))
    from collector import tail_log_file, collect_system_metrics

# Load Config
CONFIG_PATH = os.getenv("AISIEM_AGENT_CONFIG_PATH", os.path.join(os.path.dirname(__file__), "config.json"))

def load_config() -> dict:
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, "r") as f:
            return json.load(f)
    return {
        "device_id": "device-host-01",
        "hostname": "corporate-triage-node",
        "host_url": "ws://localhost:8765",
        "api_key": "aisiem-key-supersecret-2026",
        "log_file": "/var/log/auth.log",
        "heartbeat_interval": 15
    }

config = load_config()

def get_local_ip() -> str:
    """Dynamically resolves the primary local IP address of this machine."""
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        return local_ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"

# Use ip_address from config if explicitly set, otherwise resolve dynamically
# This prevents wrong IPs on devices with multiple network interfaces (e.g. RPi)
DEVICE_IP = config.get("ip_address") or get_local_ip()

# Local simulated firewall state
local_blocked_ips = set()
stop_event = threading.Event()

async def heartbeat_sender(websocket, device_id: str, hostname: str, interval: int):
    """Periodically transmits real device metrics heartbeats to the host."""
    while not stop_event.is_set():
        metrics = {}
        try:
            metrics = collect_system_metrics()
        except Exception as e:
            print(f"[-] Local metrics collection error: {e}")
            
        payload = {
            "type": "heartbeat",
            "device_id": device_id,
            "hostname": hostname,
            "ip_address": DEVICE_IP,
            "status": "HEALTHY" if not local_blocked_ips else "ISOLATED",
            "metrics": metrics
        }
        
        # If connection is lost, these calls raise exceptions to bubble up to main_loop
        await websocket.send(json.dumps(payload))
        resp = await websocket.recv()

        try:
            cmd_data = json.loads(resp)
            if "command" in cmd_data:
                await handle_incoming_command(cmd_data)
        except Exception as e:
            print(f"[-] Command processing error: {e}")
            
        await asyncio.sleep(interval)

log_queue = asyncio.Queue()

def log_tailer_thread(log_file: str, loop: asyncio.AbstractEventLoop):
    """Runs in a separate thread and pushes new lines to the asyncio queue."""
    for log_line in tail_log_file(log_file, stop_event):
        if stop_event.is_set():
            break
        # Thread-safe scheduling of the queue put operation
        asyncio.run_coroutine_threadsafe(log_queue.put(log_line), loop)

async def log_transmitter(websocket, device_id: str, hostname: str, log_file: str):
    """Transmits accumulated log lines to the host every 4 seconds."""
    while not stop_event.is_set():
        await asyncio.sleep(4.0)
        
        # Dequeue all currently accumulated logs
        logs_to_send = []
        while not log_queue.empty():
            try:
                logs_to_send.append(log_queue.get_nowait())
            except asyncio.QueueEmpty:
                break
                
        # Send each log line sequentially
        for log_line in logs_to_send:
            payload = {
                "type": "log",
                "device_id": device_id,
                "hostname": hostname,
                "ip_address": DEVICE_IP,
                "content": log_line
            }
            try:
                await websocket.send(json.dumps(payload))
                await websocket.recv()  # Acknowledge
                log_queue.task_done()
            except Exception:
                # Re-queue unsent logs at the front if network connection fails
                await log_queue.put(log_line)
                raise

async def handle_incoming_command(cmd_data: dict):
    """Processes isolation and blocking commands sent from the host."""
    command = cmd_data.get("command")
    target_ip = cmd_data.get("target_ip")

    if command == "block_ip":
        local_blocked_ips.add(target_ip)
        print(f"\n[!] AGENT REMEDIATION RECEIVED: Local firewall isolated IP {target_ip}.")
    elif command == "allow_ip":
        local_blocked_ips.discard(target_ip)
        print(f"\n[+] AGENT REMEDIATION RECEIVED: IP {target_ip} unblocked.")

async def main_loop():
    """Manages WebSocket connection and launches heartbeat + log transmitters."""
    device_id  = config.get("device_id")
    hostname   = config.get("hostname")
    host_url   = config.get("host_url")
    log_file   = config.get("log_file", "/var/log/auth.log")
    hb_interval = config.get("heartbeat_interval", 15)

    print(f"[*] Starting AISIEM Agent — {device_id} ({hostname})")
    print(f"[*] Monitoring log file: {log_file}")
    print(f"[*] Reporting to server: {host_url}")

    while not stop_event.is_set():
        try:
            print(f"[*] Connecting to AISIEM Host at {host_url}...")
            async with websockets.connect(host_url) as websocket:
                print(f"[+] Connected! Streaming live telemetry...")
                await asyncio.gather(
                    heartbeat_sender(websocket, device_id, hostname, hb_interval),
                    log_transmitter(websocket, device_id, hostname, log_file)
                )
        except Exception as e:
            print(f"[-] Connection failed: {str(e)}. Retrying in 5s...")
            await asyncio.sleep(5)

def run_agent():
    # Create the asyncio event loop
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    
    # Launch log tailer thread
    log_file = config.get("log_file", "/var/log/auth.log")
    tailer_thread = threading.Thread(
        target=log_tailer_thread, 
        args=(log_file, loop), 
        daemon=True
    )
    tailer_thread.start()

    try:
        loop.run_until_complete(main_loop())
    except KeyboardInterrupt:
        stop_event.set()
        print("\n[*] Agent shutting down cleanly.")
    finally:
        loop.close()

if __name__ == "__main__":
    run_agent()
