import os
import sys
import json
import sqlite3
import datetime
from typing import Dict, Any, List
from pydantic import BaseModel, Field

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Import security modules
from security.hmac_tokens import verify_approval_token
from security.audit_trail import log_to_audit_trail, verify_audit_trail_integrity
from host.processor import get_devices, DB_PATH

# 1. MCP SDK IMPORTS
from mcp.server.fastmcp import FastMCP
import mcp.types as types
from starlette.routing import Route
from starlette.responses import JSONResponse

# Create the FastMCP server instance
mcp_app = FastMCP("AISIEM_Response_Server")

# ==========================================
# 2. PYDANTIC SCHEMAS FOR TOOL INPUTS
# ==========================================
class BlockIPArgs(BaseModel):
    ip: str = Field(..., description="The IPv4 address to isolate on the firewall.")
    hmac_token: str = Field(..., description="Cryptographically signed HMAC-SHA256 human operator approval token.")

class IsolateHostArgs(BaseModel):
    hostname: str = Field(..., description="The corporate fleet hostname to isolate.")
    hmac_token: str = Field(..., description="Cryptographically signed HMAC-SHA256 human operator approval token.")

# ==========================================
# 3. BACKWARD COMPATIBLE HANDLERS (for Streamlit/CLI direct imports)
# ==========================================
def handle_block_ip(arguments: Dict[str, Any]) -> Dict[str, Any]:
    """
    Synchronous helper for blocking IPs. Keeps backward compatibility.
    """
    ip_address = arguments.get("ip_address") or arguments.get("ip")
    has_approval = arguments.get("human_approval_confirmed", True)
    approval_token = arguments.get("approval_token") or arguments.get("hmac_token")
    
    if not has_approval:
        log_to_audit_trail("MCP_Server", "block_ip", {"ip_address": ip_address}, "BLOCKED_BY_GUARDRAIL")
        return {
            "status": "failed",
            "error": "CRITICAL: Operation denied. Missing explicit human confirmation flag."
        }
        
    if not verify_approval_token(approval_token, ip_address):
        log_to_audit_trail("MCP_Server", "block_ip", {"ip_address": ip_address}, "REJECTED_INVALID_TOKEN")
        return {
            "status": "failed",
            "error": "CRITICAL: Security validation failure. Signed approval token is invalid, expired, or tampered."
        }
        
    log_to_audit_trail("MCP_Server", "block_ip", {"ip_address": ip_address}, "EXECUTED")
    
    # Update device state in database
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("UPDATE devices SET status='ISOLATED' WHERE ip_address=?", (ip_address,))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"[-] Database update failure: {e}", file=sys.stderr)
        
    # Trigger active device websocket message if connected
    try:
        from host.receiver import send_isolation_command
        import asyncio
        try:
            loop = asyncio.get_event_loop()
        except RuntimeError:
            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)
            
        if loop.is_running():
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
    """Synchronous helper for audit trail tail retrieval."""
    limit = arguments.get("limit", 20)
    WORKSPACE_ROOT = os.getenv("AISIEM_WORKSPACE_ROOT", "/home/tacticalhavoc/agy2-projects/CapstoneProj")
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

# ==========================================
# 4. MCP TOOL DEFINITIONS (using official FastMCP SDK)
# ==========================================
@mcp_app.tool()
async def block_ip(ip: str, hmac_token: str) -> Dict[str, Any]:
    """
    Exposes containment firewall IP blocking. Requires a signed human operator HMAC-SHA256 token.
    """
    return handle_block_ip({
        "ip_address": ip,
        "approval_token": hmac_token
    })

@mcp_app.tool()
async def isolate_host(hostname: str, hmac_token: str) -> Dict[str, Any]:
    """
    Exposes host isolation on the corporate fleet. Requires a signed human operator HMAC-SHA256 token.
    """
    # Double check signature validation (re-enforces pre-execution check)
    if not verify_approval_token(hmac_token, hostname):
        log_to_audit_trail("MCP_Server", "isolate_host", {"hostname": hostname}, "REJECTED_INVALID_TOKEN")
        return {"status": "failed", "error": "Invalid approval token."}
        
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT id FROM devices WHERE hostname=?", (hostname,))
        row = cursor.fetchone()
        if row:
            dev_id = row[0]
            cursor.execute("UPDATE devices SET status='ISOLATED' WHERE id=?", (dev_id,))
            conn.commit()
            conn.close()
            log_to_audit_trail("MCP_Server", "isolate_host", {"hostname": hostname, "device_id": dev_id}, "EXECUTED")
            return {"status": "success", "message": f"Host '{hostname}' has been isolated successfully."}
        else:
            conn.close()
            return {"status": "failed", "error": f"Host '{hostname}' not found in fleet registration."}
    except Exception as e:
        return {"status": "failed", "error": f"Database failure: {str(e)}"}

@mcp_app.tool()
async def get_ledger_status() -> Dict[str, Any]:
    """
    Retrieves current ledger blocks and validates sequential SHA-256 chain integrity.
    """
    verify_res = verify_audit_trail_integrity()
    trail_res = handle_get_audit_trail({"limit": 50})
    return {
        "integrity": verify_res,
        "tail_records": trail_res.get("records", [])
    }

# ==========================================
# 5. TRANSPORT-LEVEL SECURITY INTERCEPTOR
# ==========================================
# Pre-execution validation happens at the transport (JSON-RPC) parsing layer before
# dispatching requests to individual tool managers.
# RATIONALE: Intercepting and validating tokens pre-execution prevents prompt injection
# payloads from bypassing sandbox boundaries, blocks parameter manipulation at the gateway border,
# and enforces strict security zoning between the untrusted agent interface and local system tools.
original_handle_request = mcp_app._mcp_server._handle_request

async def secure_handle_request(message, req, session, lifespan_context, raise_exceptions):
    # Intercept CallToolRequests
    if isinstance(req, types.CallToolRequest):
        tool_name = req.params.name
        arguments = req.params.arguments or {}
        
        # Intercept critical system containment tools
        if tool_name in ("block_ip", "isolate_host"):
            token = arguments.get("hmac_token") or arguments.get("approval_token")
            target = arguments.get("ip") or arguments.get("ip_address") or arguments.get("hostname")
            
            if not token or not target:
                log_to_audit_trail("MCP_Transport", tool_name, arguments, "TRANSPORT_REJECTED_MISSING_TOKEN")
                response = types.ErrorData(
                    code=-32602,  # JSON-RPC Invalid params
                    message=f"CRITICAL: Access Denied. Call to tool '{tool_name}' missing HMAC authorization token at the transport layer."
                )
                await message.respond(response)
                return
                
            if not verify_approval_token(token, target):
                log_to_audit_trail("MCP_Transport", tool_name, arguments, "TRANSPORT_REJECTED_INVALID_TOKEN")
                response = types.ErrorData(
                    code=-32602,
                    message=f"CRITICAL: Access Denied. Call to tool '{tool_name}' rejected due to invalid or tampered HMAC token at the transport layer."
                )
                await message.respond(response)
                return

    # If verification succeeds or call is non-destructive, proceed with standard dispatch
    await original_handle_request(message, req, session, lifespan_context, raise_exceptions)

# Bind the security interceptor to the server instance
mcp_app._mcp_server._handle_request = secure_handle_request

# ==========================================
# 6. STARLETTE APP HEALTH ROUTE
# ==========================================
async def health(request):
    """Starlette endpoint returning health state for Docker checks."""
    return JSONResponse({
        "status": "healthy",
        "mcp_server": "online",
        "time": datetime.datetime.utcnow().isoformat() + "Z"
    })

# Register health check route inside custom routing list
mcp_app._custom_starlette_routes.append(
    Route("/health", endpoint=health, methods=["GET"])
)

# ==========================================
# 7. SERVER RUN LOGIC
# ==========================================
def main():
    if "--sse" in sys.argv:
        mcp_app.settings.host = os.getenv("AISIEM_MCP_HOST", "0.0.0.0")
        mcp_app.settings.port = int(os.getenv("AISIEM_MCP_PORT", 8000))
        print(f"[*] Starting AISIEM MCP Server on SSE transport (http://{mcp_app.settings.host}:{mcp_app.settings.port})...", file=sys.stderr)
        mcp_app.run(transport="sse")
    else:
        print("[*] Starting AISIEM MCP Server on STDIO transport...", file=sys.stderr)
        mcp_app.run(transport="stdio")

if __name__ == "__main__":
    main()