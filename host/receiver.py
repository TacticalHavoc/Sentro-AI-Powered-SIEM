import asyncio
import json
import os
import sys
import threading
import websockets
from typing import Dict, Any

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from host.processor import register_or_update_device, task_queue, init_db

HOST_PORT = int(os.getenv("AISIEM_HOST_PORT", 8765))

# Track connected websockets to send down containment orders if necessary
connected_clients: Dict[str, Any] = {}

async def handler(websocket):
    """Handles WebSocket communication session with a device agent."""
    device_id = None
    try:
        async for message in websocket:
            data = json.loads(message)
            msg_type = data.get("type")
            device_id = data.get("device_id")
            hostname = data.get("hostname", "unknown")
            ip_address = data.get("ip_address", "127.0.0.1")
            
            if not device_id:
                continue
                
            # Register websocket client connection
            connected_clients[device_id] = websocket
            
            if msg_type == "heartbeat":
                # Register/Update status
                status = data.get("status", "HEALTHY")
                register_or_update_device(device_id, hostname, ip_address, status)
                await websocket.send(json.dumps({"status": "acknowledged"}))
                
            elif msg_type == "log":
                log_content = data.get("content", "").strip()
                # Reject empty, whitespace-only, or suspiciously short lines
                if log_content and len(log_content) > 5:
                    task_queue.put({
                        "device_id": device_id,
                        "device_ip": ip_address,
                        "log_content": log_content
                    })
                    await websocket.send(json.dumps({"status": "queued"}))
    except websockets.exceptions.ConnectionClosed:
        pass
    finally:
        if device_id in connected_clients:
            del connected_clients[device_id]

async def send_isolation_command(device_id: str, target_ip: str, block: bool) -> bool:
    """Sends a block/isolate payload back to a specific connected device agent."""
    websocket = connected_clients.get(device_id)
    if websocket:
        try:
            payload = {
                "command": "block_ip" if block else "allow_ip",
                "target_ip": target_ip
            }
            await websocket.send(json.dumps(payload))
            return True
        except Exception:
            return False
    return False

def run_websocket_server():
    """Sync wrapper to run the asyncio WebSocket server in a separate thread."""
    init_db()
    
    # Start background log processor worker thread
    from host.processor import start_worker
    worker_thread = threading.Thread(target=start_worker, daemon=True)
    worker_thread.start()
    print("[*] Background log triage worker thread started.")
    
    async def main_async():
        async with websockets.serve(handler, "0.0.0.0", HOST_PORT):
            print(f"[*] Ingestion WebSocket server listening on 0.0.0.0:{HOST_PORT}...")
            await asyncio.Future()  # Keep running forever
            
    loop = asyncio.new_event_loop()
    asyncio.set_event_loop(loop)
    try:
        loop.run_until_complete(main_async())
    except Exception as e:
        print(f"[-] WebSocket server error: {e}", file=sys.stderr)
    finally:
        loop.close()

def start_receiver_background():
    """Starts the WebSocket receiver server in a background thread."""
    t = threading.Thread(target=run_websocket_server, daemon=True)
    t.start()
    return t

if __name__ == "__main__":
    print("=== Launching AISIEM Receiver ===")
    t = start_receiver_background()
    t.join()
