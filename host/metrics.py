import os
import sqlite3
import time
from datetime import datetime, timedelta
from host.processor import DB_PATH, task_queue

def get_queue_depth() -> int:
    """Returns the current size of the ingestion task queue."""
    try:
        return task_queue.qsize()
    except NotImplementedError:
        # qsize() may raise NotImplementedError on some platforms (like macOS)
        return 0

def get_live_metrics() -> dict:
    """
    Calculates live dashboard metrics from the SQLite database:
    - Events Per Second (EPS) in the last 60 seconds.
    - Threats detected per minute.
    - Total threat count.
    - Database size.
    """
    if not os.path.exists(DB_PATH):
        return {
            "eps": 0.0,
            "threats_per_min": 0.0,
            "total_events": 0,
            "total_threats": 0
        }
        
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    now = datetime.utcnow()
    one_min_ago = (now - timedelta(seconds=60)).isoformat() + "Z"
    
    # 1. Total events and threats
    cursor.execute("SELECT COUNT(*), SUM(is_threat) FROM logs")
    row = cursor.fetchone()
    total_events = row[0] or 0
    total_threats = row[1] or 0
    
    # 2. Ingested events in the last 60 seconds (for EPS)
    cursor.execute("SELECT COUNT(*) FROM logs WHERE timestamp >= ?", (one_min_ago,))
    events_last_min = cursor.fetchone()[0] or 0
    eps = round(events_last_min / 60.0, 2)
    
    # 3. Threats in the last 60 seconds
    cursor.execute("SELECT COUNT(*) FROM logs WHERE timestamp >= ? AND is_threat = 1", (one_min_ago,))
    threats_last_min = cursor.fetchone()[0] or 0
    
    conn.close()
    
    return {
        "eps": eps,
        "threats_per_min": threats_last_min,
        "total_events": total_events,
        "total_threats": total_threats,
        "queue_depth": get_queue_depth()
    }
