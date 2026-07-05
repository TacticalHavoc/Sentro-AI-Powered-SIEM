import os
import sys
import click
import json
import time

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

from agents.pipeline import SOCPipeline, SecurityContext, UntrustedLogPayload
from mcp_server.server import handle_block_ip
from security.hmac_tokens import generate_approval_token
from security.audit_trail import verify_audit_trail_integrity
from host.processor import get_devices, process_single_log, register_or_update_device
from evaluation.evaluate import run_evaluation

@click.group()
def main():
    """AISIEM Management CLI Console."""
    pass

# ==========================================
# DEVICE SUBCOMMANDS
# ==========================================
@main.group(name="device")
def device():
    """Manage monitored corporate fleet devices."""
    pass

@device.command(name="list")
def device_list():
    """List all registered corporate fleet devices."""
    click.echo(click.style("=== AISIEM Monitored Fleet ===", fg="cyan", bold=True))
    devices = get_devices()
    if not devices:
        # Seed standard if empty
        register_or_update_device("device-host-01", "corporate-triage-node", "192.168.1.50")
        devices = get_devices()
        
    for d in devices:
        status_color = "red" if d["status"] == "UNDER ATTACK" else "green"
        if d["status"] == "ISOLATED":
            status_color = "yellow"
        click.echo(
            f"Device ID: {d['id']} | Host: {d['hostname']} | IP: {d['ip_address']} | "
            f"Status: " + click.style(d["status"], fg=status_color, bold=True)
        )

@device.command(name="status")
@click.argument("device_id")
def device_status(device_id):
    """Check status and details of a specific device."""
    devices = get_devices()
    target = None
    for d in devices:
        if d["id"] == device_id:
            target = d
            break
            
    if not target:
        click.echo(click.style(f"[-] Error: Device {device_id} not found.", fg="red"))
        return
        
    click.echo(click.style(f"=== Device Status: {device_id} ===", fg="cyan", bold=True))
    click.echo(f"Hostname      : {target['hostname']}")
    click.echo(f"IP Address    : {target['ip_address']}")
    click.echo(f"Current State : {target['status']}")
    click.echo(f"Last Heartbeat: {time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(target['last_heartbeat']))}")

# ==========================================
# THREAT INVESTIGATION
# ==========================================
@main.command(name="investigate")
@click.option("--log", required=False, help="Explicit log content string.")
@click.option("--ip", default="192.168.1.50", help="IP address associated with the log.")
def investigate(log, ip):
    """Run full triage and analysis pipeline on a log payload."""
    click.echo(click.style("=== Launching CLI Investigation Pipeline ===", fg="cyan", bold=True))
    
    raw_content = log if log else "timestamp='2026-07-04 18:23:01' event='Successful SSH login - Session opened for user root' source_ip='192.168.1.50'"
    
    click.echo("[*] Submitting log to XML structural isolation analyzer...")
    res = process_single_log("device-host-01", ip, raw_content)
    
    click.echo("\n" + click.style("--- Agent Assessment Results ---", fg="yellow", bold=True))
    click.echo(f"Calculated Severity Score : {res.severity_score}/10")
    click.echo(f"Is Real Threat            : {res.is_real_threat}")
    click.echo(f"MITRE ATT&CK Tactics       : {', '.join(res.mitre_enrichment)}")
    click.echo(f"Known Pattern Flagged     : {res.known_pattern_flagged}")
    click.echo(f"Structural Isolation Held : {res.structural_isolation_held}")
    click.echo(f"Proposed Remediation       : {res.remediation_plan}\n")

# ==========================================
# FIREWALL CONTAINMENT BLOCK
# ==========================================
@main.command(name="block")
@click.option("--ip", required=True, help="IP address to isolate on the firewall.")
def block(ip):
    """Execute IP block command via MCP with signed approval token verification."""
    click.echo(click.style("⚠️  MANDATORY HUMAN APPROVAL GATE REQUIRED", fg="red", bold=True))
    confirm = click.confirm(f"Do you approve isolating and blocking IP address {ip}?", default=False)
    
    if confirm:
        # 1. Generate cryptographic signed HMAC approval token
        token = generate_approval_token(ip)
        click.echo("[+] Signature approval token generated. Dispatching containment order...")
        
        # 2. Invoke mcp server block action with verification token
        mcp_res = handle_block_ip({
            "ip_address": ip,
            "human_approval_confirmed": True,
            "approval_token": token
        })
        
        if mcp_res.get("status") == "success":
            click.echo(click.style(f"[+] Success: {mcp_res.get('message')}", fg="green", bold=True))
        else:
            click.echo(click.style(f"[-] Block Action Rejected: {mcp_res.get('error')}", fg="red", bold=True))
    else:
        click.echo(click.style("[-] Execution explicitly denied. Remediations aborted.", fg="yellow"))
        # Execute failed mock block logic for audit trailing
        handle_block_ip({
            "ip_address": ip,
            "human_approval_confirmed": False
        })

# ==========================================
# AUDIT TRAIL VERIFICATION
# ==========================================
@main.group(name="audit")
def audit():
    """Audit Trail Ledger management."""
    pass

@audit.command(name="verify")
def audit_verify():
    """Verify cryptographic hash integrity chain of the audit log."""
    click.echo(click.style("[*] Computing cryptographic audit hashes...", fg="cyan"))
    status = verify_audit_trail_integrity()
    
    if status["valid"]:
        click.echo(click.style(f"[+] PASS: {status['message']}", fg="green", bold=True))
    else:
        click.echo(click.style(f"[-] FAIL: Cryptographic audit validation error - {status['error']}", fg="red", bold=True))

# ==========================================
# BENCHMARK VALIDATION
# ==========================================
@main.command(name="benchmark")
def benchmark():
    """Run Antigravity evaluations over labeled dataset."""
    run_evaluation()

if __name__ == "__main__":
    main()