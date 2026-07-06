import os
import json
import hashlib
import threading
from typing import Dict, Any

# Load workspace root dynamically to share database files across Docker containers
WORKSPACE_ROOT = os.getenv("AISIEM_WORKSPACE_ROOT", "/home/tacticalhavoc/agy2-projects/CapstoneProj")
AUDIT_LOG_PATH = os.path.join(WORKSPACE_ROOT, "data/audit/audit_trail.json")

audit_lock = threading.Lock()

def log_to_audit_trail(agent: str, action: str, details: Dict[str, Any], status: str) -> str:
    """
    Appends an execution record to the tamper-evident hash-chained audit trail.
    Reads the last line's hash to chain the current line's hash.
    File mode is strictly open as 'a' (append) to enforce Rule 5 & Guardrail 3.
    """
    with audit_lock:
        os.makedirs(os.path.dirname(AUDIT_LOG_PATH), exist_ok=True)
        
        prev_hash = "0000000000000000000000000000000000000000000000000000000000000000"
        
        # Read last line's hash to build the chain
        if os.path.exists(AUDIT_LOG_PATH) and os.path.getsize(AUDIT_LOG_PATH) > 0:
            try:
                with open(AUDIT_LOG_PATH, "r") as f:
                    lines = f.readlines()
                    if lines:
                        last_line = lines[-1].strip()
                        if last_line:
                            last_entry = json.loads(last_line)
                            if "hash" in last_entry:
                                prev_hash = last_entry["hash"]
            except Exception:
                # If parsing fails, chain is broken or file is empty/corrupt
                pass

        import datetime
        timestamp = datetime.datetime.utcnow().isoformat() + "Z"
        
        payload = {
            "timestamp": timestamp,
            "agent": agent,
            "action": action,
            "details": details,
            "status": status,
            "prev_hash": prev_hash
        }
        
        # Recalculate hash (keys sorted for deterministic hashing)
        payload_str = json.dumps(payload, sort_keys=True)
        current_hash = hashlib.sha256(payload_str.encode()).hexdigest()
        payload["hash"] = current_hash
        
        # Append strictly
        with open(AUDIT_LOG_PATH, "a") as f:
            f.write(json.dumps(payload) + "\n")
            
        return current_hash

def verify_audit_trail_integrity() -> Dict[str, Any]:
    """
    Reads the entire ledger and recalculates the hash chain from line 1.
    Flags any missing fields, invalid hashes, or incorrect linkages.
    """
    if not os.path.exists(AUDIT_LOG_PATH):
        return {
            "valid": True,
            "message": "Audit trail ledger does not exist yet.",
            "records_checked": 0
        }
        
    try:
        with open(AUDIT_LOG_PATH, "r") as f:
            lines = [line.strip() for line in f.readlines() if line.strip()]
            
        expected_prev_hash = "0000000000000000000000000000000000000000000000000000000000000000"
        
        for i, line in enumerate(lines):
            try:
                entry = json.loads(line)
            except Exception:
                return {
                    "valid": False,
                    "error": f"Invalid JSON syntax at line {i+1}.",
                    "tampered_line": i + 1
                }
                
            if "hash" not in entry or "prev_hash" not in entry:
                return {
                    "valid": False,
                    "error": f"Cryptographic parameters (hash/prev_hash) missing at line {i+1}.",
                    "tampered_line": i + 1
                }
                
            # 1. Verify prev_hash link
            if entry["prev_hash"] != expected_prev_hash:
                return {
                    "valid": False,
                    "error": f"Chain link broken at line {i+1}: expected prev_hash '{expected_prev_hash[:10]}...', got '{entry['prev_hash'][:10]}...'.",
                    "tampered_line": i + 1
                }
                
            # 2. Recompute current hash
            payload_to_hash = {k: v for k, v in entry.items() if k != "hash"}
            recalculated_hash = hashlib.sha256(json.dumps(payload_to_hash, sort_keys=True).encode()).hexdigest()
            
            if entry["hash"] != recalculated_hash:
                return {
                    "valid": False,
                    "error": f"Data tampering detected at line {i+1}: stored hash '{entry['hash'][:10]}...' does not match calculated '{recalculated_hash[:10]}...'.",
                    "tampered_line": i + 1
                }
                
            expected_prev_hash = entry["hash"]
            
        return {
            "valid": True,
            "message": f"Cryptographic integrity verified. All {len(lines)} records are intact and chained.",
            "records_checked": len(lines)
        }
    except Exception as e:
        return {
            "valid": False,
            "error": f"System verification failure: {str(e)}",
            "tampered_line": -1
        }
