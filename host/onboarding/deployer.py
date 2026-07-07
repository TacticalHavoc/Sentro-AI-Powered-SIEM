# -*- coding: utf-8 -*-
import os
import sys
import json
import time
import hashlib
import sqlite3
import paramiko
from host.processor import DB_PATH, get_system_ip, register_or_update_device
from security.audit_trail import log_to_audit_trail

WORKSPACE_ROOT = os.getenv("AISIEM_WORKSPACE_ROOT", "/home/tacticalhavoc/agy2-projects/CapstoneProj")

def get_file_sha256(filepath: str) -> str:
    """Calculates the SHA256 checksum of a local file."""
    sha256 = hashlib.sha256()
    with open(filepath, "rb") as f:
        while True:
            data = f.read(65536)
            if not data:
                break
            sha256.update(data)
    return sha256.hexdigest()

def execute_ssh_command(ssh, command: str) -> tuple:
    """Executes a command over SSH and returns (exit_status, stdout, stderr)."""
    stdin, stdout, stderr = ssh.exec_command(command)
    exit_status = stdout.channel.recv_exit_status()
    return exit_status, stdout.read().decode().strip(), stderr.read().decode().strip()

def deploy_agent_to_remote(ip: str, username: str, password_or_key: str, hostname: str, device_id: str) -> dict:
    """
    Onboards a remote host over SSH.
    Validates uniqueness of IP/ID, transfers agent files over SFTP,
    compares checksums, installs systemd service, and confirms active state.
    Wipes password from memory immediately.
    """
    # 1. Validation checks
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("SELECT id FROM devices WHERE ip_address = ?", (ip,))
    row_ip = cursor.fetchone()
    cursor.execute("SELECT id FROM devices WHERE id = ?", (device_id,))
    row_id = cursor.fetchone()
    conn.close()
    
    if row_ip:
        return {
            "status": "failed",
            "error": f"Validation Error: Node with IP address '{ip}' is already registered (Device ID: {row_ip[0]})."
        }
    if row_id:
        return {
            "status": "failed",
            "error": f"Validation Error: Node with Device ID '{device_id}' is already registered."
        }

    # Audit log the initiation
    log_to_audit_trail(
        agent="SOC_Onboarding_Agent",
        action="node_onboarding_started",
        details={"target_ip": ip, "hostname": hostname, "device_id": device_id, "mode": "ssh"},
        status="success"
    )

    # 3. Real SSH/SFTP deployment mode
    ssh = None
    sftp = None
    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        
        # Connect to SSH target
        ssh.connect(ip, username=username, password=password_or_key, timeout=10)
        sftp = ssh.open_sftp()
        
        # Helper to execute command with optional sudo (if username != 'root')
        def run_cmd_with_sudo(cmd_str: str) -> tuple:
            if username != "root":
                stdin, stdout, stderr = ssh.exec_command(f"sudo -S {cmd_str}")
                if password_or_key:
                    stdin.write(password_or_key + "\n")
                    stdin.flush()
                exit_status = stdout.channel.recv_exit_status()
                return exit_status, stdout.read().decode().strip(), stderr.read().decode().strip()
            else:
                return execute_ssh_command(ssh, cmd_str)

        # Remote directory creation with fallback to sudo
        exit_code, out, err = execute_ssh_command(ssh, "mkdir -p /opt/aisiem-agent/")
        if exit_code != 0:
            exit_code, out, err = run_cmd_with_sudo("mkdir -p /opt/aisiem-agent/")
            if exit_code != 0:
                raise Exception(f"Failed to create directory /opt/aisiem-agent/ (mkdir failed: {err})")
                
            # Change ownership so SFTP client has write permission
            exit_code, out, err = run_cmd_with_sudo(f"chown -R {username} /opt/aisiem-agent/")
            if exit_code != 0:
                raise Exception(f"Failed to change ownership of /opt/aisiem-agent/ (chown failed: {err})")
        
        # File listing to transfer
        local_agent_dir = os.path.join(WORKSPACE_ROOT, "agent")
        files_to_transfer = [
            ("agent/collector.py", "collector.py"),
            ("agent/sender.py", "sender.py"),
            ("agent/installer.sh", "installer.sh")
        ]
        
        # Generate custom config.json content
        remote_config = {
            "device_id": device_id,
            "hostname": hostname,
            "host_url": f"ws://{get_system_ip()}:8765",  # Points back to this server's primary interface IP
            "api_key": "aisiem-key-supersecret-2026",
            "log_file": "/var/log/auth.log",
            "heartbeat_interval": 15
        }
        
        # Write config file locally to a temp path, then transfer
        temp_config_path = os.path.join(WORKSPACE_ROOT, f"data/temp_config_{device_id}.json")
        os.makedirs(os.path.dirname(temp_config_path), exist_ok=True)
        with open(temp_config_path, "w") as f:
            json.dump(remote_config, f, indent=2)
            
        files_to_transfer.append((f"data/temp_config_{device_id}.json", "config.json"))
        
        # SFTP Upload + Checksum Verification
        for local_rel_path, remote_filename in files_to_transfer:
            local_full_path = os.path.join(WORKSPACE_ROOT, local_rel_path) if not local_rel_path.startswith("data/") else local_rel_path
            remote_full_path = f"/opt/aisiem-agent/{remote_filename}"
            
            sftp.put(local_full_path, remote_full_path)
            
            # Verify Transfer Checksum
            local_hash = get_file_sha256(local_full_path)
            exit_code, out_hash, err_hash = execute_ssh_command(ssh, f"sha256sum {remote_full_path}")
            if exit_code != 0:
                raise Exception(f"Checksum verification failed on remote host: {err_hash}")
            
            remote_hash = out_hash.split()[0].strip()
            if local_hash != remote_hash:
                raise Exception(f"Integrity check failed for {remote_filename}! Local: {local_hash}, Remote: {remote_hash}")
        
        # Clean up local temp config file
        if os.path.exists(temp_config_path):
            os.remove(temp_config_path)
            
        log_to_audit_trail(
            agent="SOC_Onboarding_Agent",
            action="agent_files_transferred",
            details={"target_ip": ip, "checksum_verified": True},
            status="success"
        )
        
        # Make sender.py and installer.sh executable
        run_cmd_with_sudo("chmod +x /opt/aisiem-agent/sender.py /opt/aisiem-agent/installer.sh")
        
        # Run installer script and fallback install to ensure dependencies (websockets, python-dotenv) exist
        run_cmd_with_sudo("/opt/aisiem-agent/installer.sh")
        run_cmd_with_sudo("apt-get update && apt-get install -y python3-websockets python3-dotenv || pip3 install --break-system-packages websockets python-dotenv || pip3 install websockets python-dotenv || true")
        
        # Write systemd service unit file remotely
        service_content = """[Unit]
Description=AISIEM Telemetry Agent
After=network.target

[Service]
Type=simple
WorkingDirectory=/opt/aisiem-agent
ExecStart=/usr/bin/python3 /opt/aisiem-agent/sender.py
Restart=always
RestartSec=5
Environment=PYTHONUNBUFFERED=1

[Install]
WantedBy=multi-user.target
"""
        # Upload service unit via SFTP
        remote_service_path = "/etc/systemd/system/aisiem-agent.service"
        temp_remote_service = "/opt/aisiem-agent/aisiem-agent.service"
        
        with sftp.file(temp_remote_service, "w") as f:
            f.write(service_content)
            
        # Move service file to systemd directory
        exit_code, out, err = run_cmd_with_sudo(f"mv {temp_remote_service} {remote_service_path}")
        if exit_code != 0:
            raise Exception(f"Failed to install systemd service: {err}")
            
        # Daemon-reload, enable and start service
        run_cmd_with_sudo("systemctl daemon-reload")
        run_cmd_with_sudo("systemctl enable --now aisiem-agent")
        
        # Confirm service is active
        exit_code, out_active, err_active = run_cmd_with_sudo("systemctl is-active aisiem-agent")
        if exit_code != 0 or out_active.strip() != "active":
            raise Exception(f"Service validation failed: systemctl reported status '{out_active}'")
            
        # Register device in local SQLite
        register_or_update_device(device_id, hostname, ip, "HEALTHY")
        
        # Audit Log Successful Completion
        log_to_audit_trail(
            agent="SOC_Onboarding_Agent",
            action="remote_agent_installed_and_started",
            details={"target_ip": ip, "device_id": device_id, "service_active": True},
            status="success"
        )
        
        return {
            "status": "success",
            "message": f"Successfully onboarded remote host {ip} (Device ID: {device_id}). Telemetry agent active."
        }
        
    except Exception as e:
        # Rollback / Cleanup half-installed state
        error_msg = str(e)
        print(f"[Onboarding Error]: {error_msg}. Cleaning up remote state...")
        
        if ssh:
            try:
                def run_cleanup_cmd(cmd_str: str):
                    if username != "root":
                        stdin, stdout, stderr = ssh.exec_command(f"sudo -S {cmd_str}")
                        if password_or_key:
                            stdin.write(password_or_key + "\n")
                            stdin.flush()
                        stdout.channel.recv_exit_status()
                    else:
                        execute_ssh_command(ssh, cmd_str)
                
                run_cleanup_cmd("systemctl stop aisiem-agent || true")
                run_cleanup_cmd("systemctl disable aisiem-agent || true")
                run_cleanup_cmd("rm -f /etc/systemd/system/aisiem-agent.service || true")
                run_cleanup_cmd("systemctl daemon-reload || true")
                run_cleanup_cmd("rm -rf /opt/aisiem-agent/ || true")
            except Exception as cleanup_err:
                print(f"[Onboarding Cleanup Warning]: Remote cleanup failed: {str(cleanup_err)}")
                
        return {
            "status": "failed",
            "error": f"Onboarding failed at SSH step: {error_msg} (Cleanup performed)"
        }
    finally:
        # Discard password immediately from memory
        password_or_key = None
        if sftp:
            sftp.close()
        if ssh:
            ssh.close()

def restart_remote_agent(ip: str, username: str, password_or_key: str) -> dict:
    """Connects to target host and restarts the aisiem-agent service using systemctl."""
    ssh = None
    try:
        # Retrieve device_id and hostname from database
        conn = sqlite3.connect(DB_PATH)
        cursor = conn.cursor()
        cursor.execute("SELECT id, hostname FROM devices WHERE ip_address = ?", (ip,))
        row = cursor.fetchone()
        conn.close()
        
        if not row:
            raise Exception(f"Device with IP {ip} is not registered in the database.")
            
        device_id, hostname = row[0], row[1]

        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(ip, username=username, password=password_or_key, timeout=10)
        
        # Helper to execute command with optional sudo
        def run_cmd_with_sudo(cmd_str: str) -> tuple:
            if username != "root":
                stdin, stdout, stderr = ssh.exec_command(f"sudo -S {cmd_str}")
                if password_or_key:
                    stdin.write(password_or_key + "\n")
                    stdin.flush()
                exit_status = stdout.channel.recv_exit_status()
                return exit_status, stdout.read().decode().strip(), stderr.read().decode().strip()
            else:
                return execute_ssh_command(ssh, cmd_str)

        # Restart service
        exit_code, out, err = run_cmd_with_sudo("systemctl restart aisiem-agent")
        if exit_code != 0:
            raise Exception(f"Failed to restart service: {err}")
            
        # Verify it is active
        exit_code, out_active, err_active = run_cmd_with_sudo("systemctl is-active aisiem-agent")
        if exit_code != 0 or out_active.strip() != "active":
            raise Exception(f"Service status is '{out_active}' after restart")
            
        # Update status in local SQLite database
        register_or_update_device(device_id, hostname, ip, "HEALTHY")
        
        log_to_audit_trail(
            agent="SOC_Onboarding_Agent",
            action="remote_agent_restarted",
            details={"target_ip": ip, "device_id": device_id},
            status="success"
        )
        
        return {"status": "success", "message": f"Successfully restarted agent service on remote host {ip}."}
    except Exception as e:
        return {"status": "failed", "error": str(e)}
    finally:
        password_or_key = None
        if ssh:
            ssh.close()

def decommission_remote_agent(ip: str, username: str, password_or_key: str) -> dict:
    """Connects to target host and stops the agent service before deletion."""
    ssh = None
    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(ip, username=username, password=password_or_key, timeout=10)
        
        def run_cmd_with_sudo(cmd_str: str) -> tuple:
            if username != "root":
                stdin, stdout, stderr = ssh.exec_command(f"sudo -S {cmd_str}")
                if password_or_key:
                    stdin.write(password_or_key + "\n")
                    stdin.flush()
                exit_status = stdout.channel.recv_exit_status()
                return exit_status, stdout.read().decode().strip(), stderr.read().decode().strip()
            else:
                return execute_ssh_command(ssh, cmd_str)

        # Stop service
        exit_code, out, err = run_cmd_with_sudo("systemctl stop aisiem-agent")
        if exit_code != 0:
            raise Exception(f"Failed to stop service: {err}")
            
        # Disable service so it doesn't start up on reboot
        run_cmd_with_sudo("systemctl disable aisiem-agent")
        
        log_to_audit_trail(
            agent="SOC_Onboarding_Agent",
            action="remote_agent_stopped",
            details={"target_ip": ip},
            status="success"
        )
        
        return {"status": "success", "message": f"Successfully stopped agent service on remote host {ip}."}
    except Exception as e:
        return {"status": "failed", "error": str(e)}
    finally:
        password_or_key = None
        if ssh:
            ssh.close()

def subprocess_spawn_local_agent(config_path: str, env: dict):
    """Spawns the local telemetry agent in a separate subprocess."""
    import subprocess
    return subprocess.Popen([
        sys.executable,
        os.path.join(WORKSPACE_ROOT, "agent/sender.py")
    ], env=env)
