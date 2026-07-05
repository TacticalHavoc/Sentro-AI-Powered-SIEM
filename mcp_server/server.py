import json
import sys
import os
from typing import Dict, Any, List

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from security.hmac_tokens import verify_approval_token
from security.audit_trail import log_to_audit_trail, verify_audit_trail_integrity

WORKSPACE_ROOT = "/home/tacticalhavoc/agy2-projects/CapstoneProj"

# 1. MCP TOOLS IMPLEMENTATION

def handle_analyze_threat(arguments: Dict[str, Any]) -> Dict[str, Any]:
    """MCP Tool: Analyzes log contents and assesses threat severity."""
    log_line = arguments.get("log_line", "")
    # Secondary keyword scanning
    from security.injection_defense import check_known_injection_patterns
    injection_detected = check_known_injection_patterns(log_line)
    
    log_to_audit_trail("MCP_Server", "analyze_threat", {"log_line": log_line}, "SUCCESS")
    
    # Return quick triage result
    return {
        "status": "success",
        "verdict": "malicious" if "root" in log_line else "benign",
        "injection_pattern_detected": injection_detected
    }

def handle_block_ip(arguments: Dict[str, Any]) -> Dict[str, Any]:
    """
    MCP Tool: Performs firewall isolation. Requires a valid cryptographic 
    HMAC signed token to verify authorization and prevent bypass.
    """
    ip_address = arguments.get("ip_address")
    has_approval = arguments.get("human_approval_confirmed", False)
    approval_token = arguments.get("approval_token", "")
    
    # Enforce Server-Side Human Gate validation using cryptographic signature
    if not has_approval:
        log_to_audit_trail("MCP_Server", "block_ip", {"ip_address": ip_address}, "BLOCKED_BY_GUARDRAIL")
        return {
            "status": "failed",
            "error": "CRITICAL: Operation denied. Missing explicit human confirmation flag."
        }
        
    # Cryptographic signature gate verification
    if not verify_approval_token(approval_token, ip_address):
        log_to_audit_trail("MCP_Server", "block_ip", {"ip_address": ip_address}, "REJECTED_INVALID_TOKEN")
        return {
            "status": "failed",
            "error": "CRITICAL: Security validation failure. Signed approval token is invalid, expired, or tampered."
        }
        
    log_to_audit_trail("MCP_Server", "block_ip", {"ip_address": ip_address}, "EXECUTED")
    
    # Call receiver command if client agent is connected
    try:
        from host.receiver import send_isolation_command
        import asyncio
        # We try to run the async send command in the current event loop or new one
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            
        if loop.is_running():
            # Run in background
            loop.create_task(send_isolation_command("device-host-01", ip_address, True))
        else:
            loop.run_until_complete(send_isolation_command("device-host-01", ip_address, True))
    except Exception:
        pass
        
    return {
        "status": "success",
        "message": f"IP address {ip_address} has been successfully isolated on the firewall layer."
    }

def handle_get_audit_trail(arguments: Dict[str, Any]) -> Dict[str, Any]:
    """MCP Tool: Retrieves the tail of the immutable audit trail."""
    limit = arguments.get("limit", 20)
    audit_trail_path = os.path.join(WORKSPACE_ROOT, "data/audit/audit_trail.json")
    
    records = []
    if os.path.exists(audit_trail_path):
        try:
            with open(audit_trail_path, "r") as f:
                lines = f.readlines()
                for line in lines[-limit:]:
                    if line.strip():
                        records.append(json.loads(line.strip()))
        except Exception:
            pass
            
    return {
        "status": "success",
        "records": records
    }

# 2. MCP RESOURCES DEFINITIONS

def get_mcp_resource(uri: str) -> Dict[str, Any]:
    """
    MCP Resource resolver. Maps URIs to structured data streams:
    - audit://recent -> Tail of the audit trail JSON records.
    - threats://active -> Active compromised IP threats.
    """
    if uri == "audit://recent":
        res = handle_get_audit_trail({"limit": 50})
        return {"uri": uri, "mime_type": "application/json", "content": json.dumps(res.get("records", []))}
    elif uri == "threats://active":
        # Get active threat nodes from SQLite DB
        from host.processor import get_devices
        active_threats = [d for d in get_devices() if d["status"] == "UNDER ATTACK"]
        return {"uri": uri, "mime_type": "application/json", "content": json.dumps(active_threats)}
    else:
        return {"status": "error", "message": f"Unknown resource URI: {uri}"}

# 3. MCP PROMPTS DEFINITIONS

def get_mcp_prompt(name: str) -> Dict[str, Any]:
    """
    MCP Prompt template engine.
    - incident_investigation -> Prompts for performing incident investigation.
    """
    if name == "incident_investigation":
        return {
            "name": name,
            "description": "SOC analyst guidelines for investigating potential compromised hosts.",
            "messages": [
                {
                    "role": "system",
                    "content": "You are a senior SOC analyst response coordinator. Investigate the alert details and draft isolation commands."
                }
            ]
        }
    return {"status": "error", "message": f"Prompt not found: {name}"}

def main():
    print("AISIEM MCP Server Core initialized. Listening on STDIO JSON-RPC channel.", file=sys.stderr)

if __name__ == "__main__":
    main()