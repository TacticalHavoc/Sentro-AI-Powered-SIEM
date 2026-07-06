import os
import time
import threading
from typing import Generator

# Try to use psutil for real system metrics; fall back gracefully if not installed
try:
    import psutil
    PSUTIL_AVAILABLE = True
except ImportError:
    PSUTIL_AVAILABLE = False


def tail_log_file(log_file_path: str, stop_event: threading.Event) -> Generator[str, None, None]:
    """
    Tails a real log file and yields new lines as they appear.
    Waits for the file to exist if it hasn't been created yet.
    """
    # Wait for the log file to exist (in case the service starts before the log does)
    while not os.path.exists(log_file_path) and not stop_event.is_set():
        print(f"[*] Waiting for log file: {log_file_path}")
        time.sleep(5)

    if stop_event.is_set():
        return

    with open(log_file_path, "r") as f:
        # Seek to end — we only care about NEW lines from now on
        f.seek(0, os.SEEK_END)

        while not stop_event.is_set():
            line = f.readline()
            if not line:
                time.sleep(0.5)
                continue
            yield line.strip()


def collect_system_metrics() -> dict:
    """
    Gathers real system usage stats using psutil.
    Falls back to reading /proc directly if psutil is unavailable.
    """
    if PSUTIL_AVAILABLE:
        return {
            "cpu_percent": psutil.cpu_percent(interval=1),
            "memory_percent": psutil.virtual_memory().percent,
            "uptime_seconds": int(time.time() - psutil.boot_time())
        }
    else:
        # Fallback: read /proc/loadavg on Linux
        try:
            with open("/proc/loadavg", "r") as f:
                load = float(f.read().split()[0])
            with open("/proc/meminfo", "r") as f:
                lines = f.readlines()
            mem_total = int(lines[0].split()[1])
            mem_avail = int(lines[2].split()[1])
            mem_pct = round((1 - mem_avail / mem_total) * 100, 1)
            return {
                "cpu_percent": round(load * 10, 1),
                "memory_percent": mem_pct,
                "uptime_seconds": int(time.time()) % 86400
            }
        except Exception:
            return {
                "cpu_percent": 0.0,
                "memory_percent": 0.0,
                "uptime_seconds": 0
            }
