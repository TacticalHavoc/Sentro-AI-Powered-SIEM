import os
import sqlite3
import json
import time
from typing import Dict, Any
from multiprocessing import Queue
from agents.pipeline import SOCPipeline, SecurityContext, UntrustedLogPayload
from security.audit_trail import log_to_audit_trail

DB_PATH = "/home/tacticalhavoc/agy2-projects/CapstoneProj/data/soc_records.db"

def init_db():
    """Initializes SQLite database schema for local standalone runs."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Monitored devices table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS devices (
            id TEXT PRIMARY KEY,
            hostname TEXT,
            ip_address TEXT,
            status TEXT,
            last_heartbeat REAL
        )
    """)
    
    # Processed log alerts table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id TEXT,
            timestamp TEXT,
            log_content TEXT,
            severity INTEGER,
            is_threat INTEGER,
            mitre_tags TEXT,
            remediation TEXT,
            status TEXT
        )
    """)
    
    conn.commit()
    conn.close()

def register_or_update_device(device_id: str, hostname: str, ip_address: str, status: str = "HEALTHY"):
    """Registers a new device or updates its heartbeat status."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute(
        "INSERT OR REPLACE INTO devices (id, hostname, ip_address, status, last_heartbeat) VALUES (?, ?, ?, ?, ?)",
        (device_id, hostname, ip_address, status, time.time())
    )
    conn.commit()
    conn.close()

def get_devices() -> list:
    """Returns all registered devices."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT id, hostname, ip_address, status, last_heartbeat FROM devices")
    rows = cursor.fetchall()
    conn.close()
    
    devices = []
    now = time.time()
    for row in rows:
        # If heartbeat is older than 45 seconds, mark device as OFFLINE
        status = row[3]
        if now - row[4] > 45:
            status = "OFFLINE"
        devices.append({
            "id": row[0],
            "hostname": row[1],
            "ip_address": row[2],
            "status": status,
            "last_heartbeat": row[4]
        })
    return devices

def save_log_analysis(device_id: str, log_content: str, context: SecurityContext):
    """Saves processed security context analysis to the local database."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    import datetime
    timestamp = datetime.datetime.utcnow().isoformat() + "Z"
    
    cursor.execute("""
        INSERT INTO logs (device_id, timestamp, log_content, severity, is_threat, mitre_tags, remediation, status)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        device_id,
        timestamp,
        log_content,
        context.severity_score,
        1 if context.is_real_threat else 0,
        ", ".join(context.mitre_enrichment),
        context.remediation_plan or "",
        "UNRESOLVED" if context.is_real_threat else "RESOLVED"
    ))
    conn.commit()
    conn.close()

def get_recent_logs(limit: int = 50) -> list:
    """Returns the most recent ingested and analyzed logs."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT l.id, d.hostname, l.timestamp, l.log_content, l.severity, l.is_threat, l.mitre_tags, l.remediation, l.status
        FROM logs l
        LEFT JOIN devices d ON l.device_id = d.id
        ORDER BY l.id DESC LIMIT ?
    """, (limit,))
    rows = cursor.fetchall()
    conn.close()
    
    logs = []
    for row in rows:
        logs.append({
            "id": row[0],
            "hostname": row[1] or "Unknown",
            "timestamp": row[2],
            "log_content": row[3],
            "severity": row[4],
            "is_threat": bool(row[5]),
            "mitre_tags": [tag.strip() for tag in row[6].split(",") if tag.strip()],
            "remediation": row[7],
            "status": row[8]
        })
    return logs

# Multi-process queue for ingestion
task_queue = Queue()

def process_single_log(device_id: str, device_ip: str, log_content: str) -> SecurityContext:
    """
    Executes the multi-agent assessment pipeline on a single log string.
    Logs the decisions to the audit trail and database.
    """
    payload = UntrustedLogPayload(
        raw_log_content=log_content,
        extracted_source_ip=device_ip
    )
    
    context = SecurityContext(log_data=payload)
    pipeline = SOCPipeline(context)
    
    # Run full pipeline
    final_state = pipeline.run_all().context
    
    # Save to local SQLite database
    save_log_analysis(device_id, log_content, final_state)
    
    # Log the ingestion and agent outcomes to audit trail
    log_to_audit_trail(
        agent="SOC_Orchestrator",
        action="ingest_analysis",
        details={
            "device_id": device_id,
            "source_ip": device_ip,
            "severity": final_state.severity_score,
            "is_threat": final_state.is_real_threat,
            "known_pattern_flagged": final_state.known_pattern_flagged,
            "structural_isolation_held": final_state.structural_isolation_held
        },
        status="PROCESSED"
    )
    
    # If a threat is detected and the device was marked healthy, mark it under attack
    if final_state.is_real_threat:
        register_or_update_device(device_id, "", device_ip, "UNDER ATTACK")
        
    return final_state

def start_worker():
    """Worker daemon that pulls from queue and processes logs."""
    init_db()
    while True:
        try:
            item = task_queue.get()
            if item is None:
                break
            device_id = item.get("device_id")
            device_ip = item.get("device_ip")
            log_content = item.get("log_content")
            process_single_log(device_id, device_ip, log_content)
        except Exception as e:
            print(f"[Worker Error]: {str(e)}")
            time.sleep(1)
