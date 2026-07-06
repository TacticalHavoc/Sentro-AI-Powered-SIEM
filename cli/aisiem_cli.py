import os
import sys
import click
import json
import sqlite3

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), '..')))

# Import individual agent skills
from agents.triage_agent import triage_log
from agents.investigator_agent import investigate_host
from agents.response_agent import draft_response
from security.audit_trail import verify_audit_trail_integrity
from host.processor import DB_PATH

@click.group()
def cli():
    """AISIEM Multi-Agent SOC Command Line Interface."""
    pass

@cli.command(name="triage")
@click.argument("log_content")
def triage(log_content):
    """
    Invoke Triage Agent individually on a raw security log line.
    Provides isolated verification of the structural parsing capabilities.
    """
    click.echo("[*] Invoking Triage Agent...")
    try:
        res, telemetry = triage_log(log_content)
        click.echo(click.style("\n=== Triage Agent Assessment ===", fg="cyan", bold=True))
        click.echo(f"Verdict        : " + click.style(res.verdict, fg="yellow" if res.verdict == "suspicious" else ("red" if res.verdict == "malicious" else "green"), bold=True))
        click.echo(f"Severity Score : {res.severity_score}/10")
        click.echo(f"Is Real Threat : {res.is_real_threat}")
        click.echo(f"Justification  : {res.justification}")
        click.echo(f"API Latency    : {telemetry['latency']:.2f}s | Cost: ${telemetry['cost']:.5f}")
    except Exception as e:
        click.echo(click.style(f"[-] Error executing Triage Agent: {str(e)}", fg="red"), err=True)

@cli.command(name="investigate")
@click.argument("log_content")
@click.argument("source_ip")
def investigate(log_content, source_ip):
    """
    Invoke Investigator Agent individually to correlate event logs and build timeline.
    """
    click.echo(f"[*] Invoking Investigator Agent for IP: {source_ip}...")
    try:
        res, telemetry = investigate_host(log_content, source_ip)
        click.echo(click.style("\n=== Investigator Agent Findings ===", fg="cyan", bold=True))
        click.echo(click.style("Correlated Incident Timeline:", fg="yellow", bold=True))
        for idx, evt in enumerate(res.threat_timeline):
            click.echo(f"  {idx + 1}. {evt}")
        click.echo(click.style("MITRE ATT&CK Tactic Mappings:", fg="yellow", bold=True))
        for tag in res.mitre_enrichment:
            click.echo(f"  - {tag}")
        click.echo(f"Summary Context: {res.justification}")
        click.echo(f"API Latency    : {telemetry['latency']:.2f}s | Cost: ${telemetry['cost']:.5f}")
    except Exception as e:
        click.echo(click.style(f"[-] Error executing Investigator Agent: {str(e)}", fg="red"), err=True)

@cli.command(name="respond")
@click.argument("log_content")
@click.argument("source_ip")
@click.argument("severity", type=int)
def respond(log_content, source_ip, severity):
    """
    Invoke Response Agent individually to draft mitigation playbook commands.
    """
    click.echo(f"[*] Invoking Response Agent...")
    try:
        res, telemetry = draft_response(log_content, source_ip, severity)
        click.echo(click.style("\n=== Response Agent Action Playbook ===", fg="cyan", bold=True))
        click.echo(click.style("Remediation Action Plan:", fg="yellow", bold=True))
        click.echo(res.remediation_plan)
        click.echo(f"Isolation Recommended : {res.isolation_recommended}")
        click.echo(f"Response Justification: {res.justification}")
        click.echo(f"API Latency           : {telemetry['latency']:.2f}s | Cost: ${telemetry['cost']:.5f}")
    except Exception as e:
        click.echo(click.style(f"[-] Error executing Response Agent: {str(e)}", fg="red"), err=True)

@cli.command(name="list-pending")
def list_pending():
    """
    List all pending security events awaiting human validation and HMAC signing.
    """
    click.echo(click.style("=== Staged Incidents Awaiting Operator Signatures ===", fg="yellow", bold=True))
    if not os.path.exists(DB_PATH):
        click.echo("[-] Database file not initialized. Run the pipeline to seed telemetry.")
        return
        
    try:
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("""
            SELECT logs.id, COALESCE(devices.hostname, 'Unknown'), logs.timestamp, logs.log_content, logs.severity, logs.remediation 
            FROM logs 
            LEFT JOIN devices ON logs.device_id = devices.id
            WHERE logs.is_threat = 1 AND logs.status = 'UNRESOLVED'
        """)
        rows = cursor.fetchall()
        conn.close()
        
        if not rows:
            click.echo("🟢 All incidents resolved. No pending actions in queue.")
            return
            
        for r in rows:
            click.echo(f"Incident ID : {r[0]}")
            click.echo(f"Host        : {r[1]}")
            click.echo(f"Timestamp   : {r[2]}")
            click.echo(f"Severity    : {r[4]}/10")
            click.echo(f"Log Content : {r[3]}")
            click.echo(f"Remediation : {r[5]}")
            click.echo(click.style("-" * 60, fg="blue"))
    except Exception as e:
        click.echo(click.style(f"[-] Database query error: {str(e)}", fg="red"), err=True)

@cli.command(name="verify-ledger")
def verify_ledger():
    """
    Audit ledger chain verification. Checks sequential block integrity hashes.
    """
    click.echo("[*] Initiating audit trail cryptographic validation...")
    status = verify_audit_trail_integrity()
    if status["valid"]:
        click.echo(click.style(f"✅ PASS: {status['message']}", fg="green", bold=True))
    else:
        click.echo(click.style(f"❌ FAIL: Cryptographic chain broken. {status['error']}", fg="red", bold=True))
        click.echo(click.style(f"Tampered Block Index: Line {status.get('tampered_line')}", fg="red"))

if __name__ == "__main__":
    cli()
