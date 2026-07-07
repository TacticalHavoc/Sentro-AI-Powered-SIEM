import os
import sqlite3
import json
import time
from typing import Dict, Any
from multiprocessing import Queue
from agents.pipeline import SOCPipeline, SecurityContext, UntrustedLogPayload
from security.audit_trail import log_to_audit_trail

# Dynamically resolve workspace root to support local as well as containerized deployments
WORKSPACE_ROOT = os.getenv("AISIEM_WORKSPACE_ROOT", "/home/tacticalhavoc/agy2-projects/CapstoneProj")
DB_PATH = os.path.join(WORKSPACE_ROOT, "data/soc_records.db")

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
    
    # Certified safe whitelist table
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS certified_safe (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source_ip TEXT,
            log_pattern TEXT,
            timestamp TEXT
        )
    """)
    
    conn.commit()
    conn.close()

def normalize_log_pattern(log_content: str) -> str:
    """Strips timestamps, PIDs, and ports to create a normalized log signature."""
    import re
    # Remove standard syslog date format (e.g. Jul 6 12:34:01)
    pattern = re.sub(r'\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}\b', '', log_content)
    # Remove ISO timestamp format
    pattern = re.sub(r'\b\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})?\b', '', pattern)
    # Remove process ID brackets (e.g. [1234])
    pattern = re.sub(r'\[\d+\]', '[]', pattern)
    # Remove dynamic port numbers (e.g. port 12345)
    pattern = re.sub(r'\bport\s+\d+\b', 'port *', pattern)
    return pattern.strip()

def certify_as_safe(source_ip: str, log_pattern: str):
    """Inserts a source IP or log pattern into the certified safe whitelist."""
    import re
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    import datetime
    timestamp = datetime.datetime.utcnow().isoformat() + "Z"
    
    # Store normalized pattern and source IP
    normalized = normalize_log_pattern(log_pattern) if log_pattern else ""
    cursor.execute(
        "INSERT INTO certified_safe (source_ip, log_pattern, timestamp) VALUES (?, ?, ?)",
        (source_ip, normalized, timestamp)
    )
    
    # Also extract any other IPs in the log and whitelist them as well
    if log_pattern:
        found_ips = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', log_pattern)
        for ip in found_ips:
            if ip != source_ip:
                cursor.execute(
                    "INSERT INTO certified_safe (source_ip, log_pattern, timestamp) VALUES (?, ?, ?)",
                    (ip, "", timestamp)
                )
                
    conn.commit()
    conn.close()

def check_certified_safe(source_ip: str, log_content: str) -> bool:
    """Checks if a log content or source IP has been whitelisted as safe."""
    import re
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT source_ip, log_pattern FROM certified_safe")
    rows = cursor.fetchall()
    conn.close()
    
    found_ips = re.findall(r'\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b', log_content)
    normalized_content = normalize_log_pattern(log_content)
    
    for ip, pattern in rows:
        if ip:
            if ip == source_ip or ip in found_ips:
                return True
        if pattern:
            normalized_pattern = normalize_log_pattern(pattern)
            if normalized_pattern and normalized_pattern in normalized_content:
                return True
    return False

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

def save_raw_log(device_id: str, device_ip: str, log_content: str):
    """Saves raw un-triaged background log telemetry directly to the database without running AI."""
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
        0, # Default severity
        0, # Default threat flag
        "", # No mitre tags yet
        "", # No playbook yet
        "UNRESOLVED" # Shows as unresolved/untriaged
    ))
    conn.commit()
    conn.close()

    # Log receipt to audit trail
    log_to_audit_trail(
        agent="Log_Ingester",
        action="log_received",
        details={
            "device_id": device_id,
            "source_ip": device_ip,
            "log_length": len(log_content)
        },
        status="QUEUED"
    )

def update_log_analysis(log_id: int, context: SecurityContext):
    """Updates an existing log record with processed analysis results."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        UPDATE logs
        SET severity = ?, is_threat = ?, mitre_tags = ?, remediation = ?, status = ?
        WHERE id = ?
    """, (
        context.severity_score,
        1 if context.is_real_threat else 0,
        ", ".join(context.mitre_enrichment),
        context.remediation_plan or "",
        "UNRESOLVED" if context.is_real_threat else "RESOLVED",
        log_id
    ))
    conn.commit()
    conn.close()

def get_recent_logs(limit: int = 50) -> list:
    """Returns the most recent ingested and analyzed logs."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT l.id, d.hostname, l.timestamp, l.log_content, l.severity, l.is_threat, l.mitre_tags, l.remediation, l.status, l.device_id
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
            "status": row[8],
            "device_id": row[9] or "Unknown"
        })
    return logs

def get_recent_unresolved_logs(limit: int = 20) -> list:
    """Returns recently ingested background telemetry logs that have not yet been triaged by AI."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        SELECT l.id, d.hostname, l.timestamp, l.log_content, l.device_id, d.ip_address
        FROM logs l
        LEFT JOIN devices d ON l.device_id = d.id
        WHERE l.severity = 0 AND l.is_threat = 0 AND (l.remediation IS NULL OR l.remediation = '') AND l.status = 'UNRESOLVED'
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
            "device_id": row[4] or "Unknown",
            "ip_address": row[5] or "127.0.0.1"
        })
    return logs

# Multi-process queue for ingestion
task_queue = Queue()

def process_single_log(device_id: str, device_ip: str, log_content: str, log_id: int = None) -> SecurityContext:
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
    
    # Check if certified safe and override threat status
    if check_certified_safe(device_ip, log_content):
        final_state.is_real_threat = False
        final_state.severity_score = 0
        final_state.remediation_plan = "None (Log/Source IP certified safe by operator)"
        final_state.mitre_enrichment = []
    
    # Save or update local SQLite database
    if log_id:
        update_log_analysis(log_id, final_state)
    else:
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
    """Worker daemon that pulls from queue and processes logs by saving them raw (no background AI load)."""
    init_db()
    while True:
        try:
            item = task_queue.get()
            if item is None:
                break
            device_id = item.get("device_id")
            device_ip = item.get("device_ip")
            log_content = item.get("log_content")
            save_raw_log(device_id, device_ip, log_content)
        except Exception as e:
            print(f"[Worker Error]: {str(e)}")
            time.sleep(1)

def get_system_ip() -> str:
    """Resolves the primary local IP address of this machine."""
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        try:
            return socket.gethostbyname(socket.gethostname())
        except Exception:
            return "127.0.0.1"

def get_local_subnet() -> str:
    """Resolves the local IP address subnet of the host machine."""
    import socket
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        parts = ip.split(".")
        return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24"
    except Exception:
        return "192.168.1.0/24"

def delete_device(device_id: str) -> bool:
    """Deletes a device from the database and returns True if found and deleted."""
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM devices WHERE id = ?", (device_id,))
    row = cursor.fetchone()
    if not row:
        conn.close()
        return False
    cursor.execute("DELETE FROM devices WHERE id = ?", (device_id,))
    cursor.execute("DELETE FROM logs WHERE device_id = ?", (device_id,))
    conn.commit()
    conn.close()
    return True


