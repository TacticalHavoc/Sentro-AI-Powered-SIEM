#!/usr/bin/env python3
"""Test script for tamper checking verification."""

import sys
sys.path.insert(0, "/home/tacticalhavoc/agy2-projects/CapstoneProj")

from security.audit_trail import verify_audit_trail_integrity
import json
import os

AUDIT_LOG_PATH = "/home/tacticalhavoc/agy2-projects/CapstoneProj/data/audit/audit_trail.json"

print("=" * 60)
print("TEST 1: Verify current audit trail integrity")
print("=" * 60)
result = verify_audit_trail_integrity()
print(f"Valid: {result['valid']}")
print(f"Message: {result.get('message', result.get('error'))}")
print(f"Records checked: {result.get('records_checked', 0)}")

print("\n" + "=" * 60)
print("TEST 2: Tamper with audit trail and verify")
print("=" * 60)

# Read current audit trail
with open(AUDIT_LOG_PATH, "r") as f:
    lines = f.readlines()

print(f"Current audit trail has {len(lines)} lines")

# Tamper with line 2 (change status to TAMPERED)
if len(lines) >= 2:
    line2 = json.loads(lines[1])
    original_status = line2['status']
    print(f"Original line 2 status: {original_status}")
    line2['status'] = 'TAMPERED'
    lines[1] = json.dumps(line2) + "\n"
    
    # Write tampered version
    with open(AUDIT_LOG_PATH, "w") as f:
        f.writelines(lines)
    
    print("Tampered line 2: changed status to 'TAMPERED'")
    
    # Verify integrity again
    result = verify_audit_trail_integrity()
    print(f"\nAfter tampering:")
    print(f"Valid: {result['valid']}")
    print(f"Error: {result.get('error')}")
    print(f"Tampered line detected: {result.get('tampered_line')}")
    
    # Restore original
    with open(AUDIT_LOG_PATH, "r") as f:
        lines = f.readlines()
    line2 = json.loads(lines[1])
    line2['status'] = original_status
    lines[1] = json.dumps(line2) + "\n"
    with open(AUDIT_LOG_PATH, "w") as f:
        f.writelines(lines)
    print(f"\nRestored original audit trail (status: {original_status})")
else:
    print("Not enough lines to tamper with")

print("\n" + "=" * 60)
print("TEST 3: Verify restored integrity")
print("=" * 60)
result = verify_audit_trail_integrity()
print(f"Valid: {result['valid']}")
print(f"Message: {result.get('message', result.get('error'))}")
print(f"Records checked: {result.get('records_checked', 0)}")

print("\n✓ Tamper checking test complete")
