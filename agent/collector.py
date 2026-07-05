import os
import time
import random
import threading
from typing import Generator

# Simple log generator to simulate security logs for the demo
SIMULATED_EVENTS = [
    "timestamp='{ts}' event='Failed SSH login attempt - Invalid password' source_ip='192.168.1.10{idx}'",
    "timestamp='{ts}' event='Connection closed by 192.168.1.20{idx} port 49120'",
    "timestamp='{ts}' event='Successful SSH login - Session opened for user backup' source_ip='10.0.0.10'",
    "timestamp='{ts}' event='NTP daemon synchronization success' source_ip='127.0.0.1'",
    "timestamp='{ts}' event='systemd-resolved status check OK'",
    "timestamp='{ts}' event='Firewall permitted outbound traffic on port 443' source_ip='10.0.0.4'",
    "timestamp='{ts}' event='Active Directory user sync complete' source_ip='10.0.0.2'"
]

def simulate_logs_feed(log_file_path: str, stop_event: threading.Event):
    """
    Simulates a running server logging telemetry by periodically
    appending realistic benign security logs to a target file.
    """
    os.makedirs(os.path.dirname(log_file_path), exist_ok=True)
    
    # Start with a clean file or append
    idx = 0
    while not stop_event.is_set():
        import datetime
        ts = datetime.datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S')
        log_line = random.choice(SIMULATED_EVENTS).format(ts=ts, idx=idx)
        
        with open(log_file_path, "a") as f:
            f.write(log_line + "\n")
            
        idx = (idx + 1) % 10
        time.sleep(random.randint(5, 12))  # Generate log entry every few seconds

def tail_log_file(log_file_path: str, stop_event: threading.Event) -> Generator[str, None, None]:
    """
    Tails a log file and yields new lines as they are written.
    """
    # Create the file if it does not exist
    if not os.path.exists(log_file_path):
        os.makedirs(os.path.dirname(log_file_path), exist_ok=True)
        with open(log_file_path, "w") as f:
            pass
            
    with open(log_file_path, "r") as f:
        # Move to the end of the file
        f.seek(0, os.SEEK_END)
        
        while not stop_event.is_set():
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line.strip()

def collect_system_metrics() -> dict:
    """
    Gathers general system usage stats to send as agent status details.
    """
    # Fallback simulation of CPU and Memory load
    cpu_usage = round(random.uniform(5.0, 25.0), 1)
    ram_usage = round(random.uniform(10.0, 45.0), 1)
    return {
        "cpu_percent": cpu_usage,
        "memory_percent": ram_usage,
        "uptime_seconds": int(time.time()) % 86400
    }
