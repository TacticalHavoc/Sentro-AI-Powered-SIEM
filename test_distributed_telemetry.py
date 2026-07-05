#!/usr/bin/env python3
"""Test script for distributed telemetry ingestion verification."""

import sys
sys.path.insert(0, "/home/tacticalhavoc/agy2-projects/CapstoneProj")

import time
import threading
from host.receiver import start_receiver_background
from host.processor import init_db, get_devices, register_or_update_device
import json
import os

print("=" * 60)
print("TEST: Distributed Telemetry Ingestion")
print("=" * 60)

# Initialize database
init_db()
print("✓ Database initialized")

# Start receiver in background
print("\n[*] Starting WebSocket receiver server...")
receiver_thread = start_receiver_background()
time.sleep(2)  # Give server time to start
print("✓ Receiver server started")

# Create temporary agent configs for 2 different devices
agent1_config = {
    "device_id": "device-host-01",
    "hostname": "corporate-triage-node-01",
    "host_url": "ws://localhost:8765",
    "api_key": "aisiem-key-supersecret-2026",
    "log_file": "/tmp/agent1_logs.log",
    "heartbeat_interval": 5
}

agent2_config = {
    "device_id": "device-host-02",
    "hostname": "corporate-triage-node-02",
    "host_url": "ws://localhost:8765",
    "api_key": "aisiem-key-supersecret-2026",
    "log_file": "/tmp/agent2_logs.log",
    "heartbeat_interval": 5
}

# Write configs
with open("/tmp/agent1_config.json", "w") as f:
    json.dump(agent1_config, f)
with open("/tmp/agent2_config.json", "w") as f:
    json.dump(agent2_config, f)

print("✓ Agent configs created")

# Simulate device registration via direct database calls (for testing)
print("\n[*] Simulating device heartbeats...")
register_or_update_device("device-host-01", "corporate-triage-node-01", "192.168.1.50", "HEALTHY")
register_or_update_device("device-host-02", "corporate-triage-node-02", "192.168.1.60", "HEALTHY")
time.sleep(1)
print("✓ Devices registered")

# Check devices in database
print("\n[*] Checking registered devices...")
devices = get_devices()
print(f"Found {len(devices)} devices:")
for device in devices:
    print(f"  - ID: {device['id']}, Hostname: {device['hostname']}, IP: {device['ip_address']}, Status: {device['status']}")

# Verify both devices are registered
if len(devices) >= 2:
    print("✓ Both devices registered successfully")
    
    # Check if both show HEALTHY status
    healthy_count = sum(1 for d in devices if d['status'] == 'HEALTHY')
    if healthy_count >= 2:
        print("✓ Both devices showing HEALTHY status")
    else:
        print(f"Note: Only {healthy_count} devices showing HEALTHY status")
else:
    print(f"✗ Expected 2 devices, found {len(devices)}")

# Test device status update to UNDER ATTACK
print("\n[*] Testing device status update to UNDER ATTACK...")
register_or_update_device("device-host-01", "corporate-triage-node-01", "192.168.1.50", "UNDER ATTACK")
time.sleep(1)
devices = get_devices()
under_attack_count = sum(1 for d in devices if d['status'] == 'UNDER ATTACK')
if under_attack_count >= 1:
    print("✓ Device status correctly updated to UNDER ATTACK")
else:
    print("✗ Device status not updated correctly")

# Cleanup
print("\n[*] Cleaning up test files...")
for f in ["/tmp/agent1_config.json", "/tmp/agent2_config.json", "/tmp/agent1_logs.log", "/tmp/agent2_logs.log"]:
    if os.path.exists(f):
        os.remove(f)

print("\n✓ Distributed telemetry ingestion test complete")
print("\nNote: Full WebSocket connectivity test requires running actual agent processes.")
print("This test verified the database layer and device registration logic.")
