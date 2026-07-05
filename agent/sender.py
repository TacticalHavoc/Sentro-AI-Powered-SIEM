import asyncio
import json
import os
import sys
import threading
import time
import websockets
from typing import Dict, Any

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from agent.collector import tail_log_file, collect_system_metrics, simulate_logs_feed

# Load Config
CONFIG_PATH = os.path.join(os.path.dirname(__file__), "config.json")

def load_config() -> dict:
    if os.path.exists(CONFIG_PATH):
        with open(CONFIG_PATH, "r") as f:
            return json.load(f)
    return {
        "device_id": "device-host-01",
        "hostname": "corporate-triage-node",
        "host_url": "ws://localhost:8765",
        "api_key": "aisiem-key-supersecret-2026",
        "log_file": "data/simulated_agent_logs.log",
        "heartbeat_interval": 15
    }

config = load_config()

# Simulated firewall blocklist
local_blocked_ips = set()
stop_event = threading.Event()

async def heartbeat_sender(websocket, device_id: str, hostname: str, interval: int):
    """Periodically transmits device metrics heartbeats to the host."""
    while not stop_event.is_set():
        try:
            metrics = collect_system_metrics()
            payload = {
                "type": "heartbeat",
                "device_id": device_id,
                "hostname": hostname,
                "ip_address": "192.168.1.50" if "01" in device_id else "192.168.1.60",
                "status": "HEALTHY" if not local_blocked_ips else "ISOLATED",
                "metrics": metrics
            }
            await websocket.send(json.dumps(payload))
            # Wait for response
            resp = await websocket.recv()
            
            # Check if there is an inbound containment command
            cmd_data = json.loads(resp)
            if "command" in cmd_data:
                await handle_incoming_command(cmd_data)
        except Exception:
            pass
        await asyncio.sleep(interval)

async def log_transmitter(websocket, device_id: str, hostname: str, log_file: str):
    """Listens for new log file writes and transmits them to the host."""
    # Loop over log tailed generator in thread executor or run async
    loop = asyncio.get_event_loop()
    
    def log_gen():
        return tail_log_file(log_file, stop_event)
        
    for log_line in log_gen():
        if stop_event.is_set():
            break
        try:
            payload = {
                "type": "log",
                "device_id": device_id,
                "hostname": hostname,
                "ip_address": "192.168.1.50" if "01" in device_id else "192.168.1.60",
                "content": log_line
            }
            await websocket.send(json.dumps(payload))
            await websocket.recv() # Acknowledge
        except Exception:
            pass
        await asyncio.sleep(0.1)

async def handle_incoming_command(cmd_data: dict):
    """Processes isolation and blocking commands sent from the host."""
    command = cmd_data.get("command")
    target_ip = cmd_data.get("target_ip")
    
    if command == "block_ip":
        local_blocked_ips.add(target_ip)
        print(f"\n[!] AGENT REMEDIATION RECEIVED: Local firewall has isolated IP {target_ip}.")
    elif command == "allow_ip":
        local_blocked_ips.discard(target_ip)
        print(f"\n[+] AGENT REMEDIATION RECEIVED: IP {target_ip} removed from local blocklist.")

async def main_loop():
    """Manages WebSocket connection and triggers heartbeat and log transmitters."""
    device_id = config.get("device_id")
    hostname = config.get("hostname")
    host_url = config.get("host_url")
    log_file = config.get("log_file")
    hb_interval = config.get("heartbeat_interval", 15)
    
    # Start log simulator thread
    sim_thread = threading.Thread(
        target=simulate_logs_feed, 
        args=(log_file, stop_event), 
        daemon=True
    )
    sim_thread.start()
    
    print(f"[*] Starting Device Agent {device_id} ({hostname})...")
    print(f"[*] Monitoring log file: {log_file}")
    
    while not stop_event.is_set():
        try:
            print(f"[*] Connecting to AISIEM Host at {host_url}...")
            async with websockets.connect(host_url) as websocket:
                print(f"[+] Connected! Transmitting telemetry stream...")
                
                # Launch concurrent send tasks
                await asyncio.gather(
                    heartbeat_sender(websocket, device_id, hostname, hb_interval),
                    log_transmitter(websocket, device_id, hostname, log_file)
                )
        except Exception as e:
            print(f"[-] Connection failed/closed: {str(e)}. Retrying in 5 seconds...")
            await asyncio.sleep(5)

def run_agent():
    try:
        asyncio.run(main_loop())
    except KeyboardInterrupt:
        stop_event.set()
        print("\n[*] Agent shutting down.")

if __name__ == "__main__":
    run_agent()
