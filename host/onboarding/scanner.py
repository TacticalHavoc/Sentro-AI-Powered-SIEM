# -*- coding: utf-8 -*-
import os
import re
import subprocess
import socket
import xml.etree.ElementTree as ET
from security.audit_trail import log_to_audit_trail

def get_dns_hostname(ip: str) -> str:
    """Attempts a reverse DNS lookup to resolve a hostname for the given IP."""
    try:
        host, _, _ = socket.gethostbyaddr(ip)
        return host
    except Exception:
        return "unknown-host"

def scan_subnet_hosts(ip_range: str) -> list:
    """
    Scans the specified CIDR range for live hosts with port 22 open using nmap.
    Returns a list of discovered hosts: [{'ip_address': str, 'hostname': str, 'os': str}].
    Falls back to a simulated list if no live hosts are discovered or if the scan fails.
    """
    discovered = []
    
    # 1. Run real nmap scan
    try:
        # -p 22: scan only SSH port
        # --open: show only hosts with open port 22
        # -oX -: export as XML output to stdout
        res = subprocess.run(
            ["nmap", "-n", "-p", "22", "--open", "-oX", "-", ip_range],
            capture_output=True,
            text=True,
            timeout=30
        )
        
        if res.returncode == 0 and res.stdout.strip():
            root = ET.fromstring(res.stdout)
            for host in root.findall("host"):
                ip = None
                addr_el = host.find("address")
                if addr_el is not None:
                    ip = addr_el.attrib.get("addr")
                
                if not ip:
                    continue
                
                # Check hostname from reverse DNS or nmap hostname elements
                hostname = "unknown-host"
                hostnames_el = host.find("hostnames")
                if hostnames_el is not None:
                    name_el = hostnames_el.find("hostname")
                    if name_el is not None:
                        hostname = name_el.attrib.get("name", "unknown-host")
                
                if hostname == "unknown-host":
                    hostname = get_dns_hostname(ip)
                
                # Attempt OS guess from XML (requires -O or service scan, so fallback is common)
                os_guess = "Linux / Unix (SSH Open)"
                os_el = host.find("os")
                if os_el is not None:
                    match_el = os_el.find("osmatch")
                    if match_el is not None:
                        os_guess = match_el.attrib.get("name", os_guess)
                
                discovered.append({
                    "ip_address": ip,
                    "hostname": hostname,
                    "os": os_guess,
                    "simulated": False
                })
    except Exception as e:
        # Ignore and let it fall back
        print(f"[Scanner Warning]: Real nmap scan failed/timed out: {str(e)}")
    
    # 2. Audit log the scan action
    log_to_audit_trail(
        agent="SOC_Onboarding_Agent",
        action="network_scan",
        details={
            "ip_range": ip_range,
            "live_hosts_found": len(discovered),
            "scan_mode": "nmap" if discovered else "simulation_fallback"
        },
        status="success"
    )

    # 3. Graceful simulation fallback if no hosts found
    if not discovered:
        prefix = "192.168.1"
        if ip_range and "/" in ip_range:
            subnet_part = ip_range.split("/")[0]
            prefix = ".".join(subnet_part.split(".")[:3])
        elif ip_range and len(ip_range.split(".")) == 4:
            prefix = ".".join(ip_range.split(".")[:3])
            
        discovered = [
            {"ip_address": f"{prefix}.45", "hostname": "corporate-triage-node-02", "os": "Ubuntu Linux 24.04 LTS", "simulated": True},
            {"ip_address": f"{prefix}.112", "hostname": "win11-ssh-node-03", "os": "Windows Server 2022 (OpenSSH)", "simulated": True},
            {"ip_address": f"{prefix}.188", "hostname": "mac-builder-01", "os": "macOS Sequoia (OpenSSH)", "simulated": True}
        ]
        
    return discovered
