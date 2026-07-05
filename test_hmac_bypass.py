#!/usr/bin/env python3
"""Test script for HMAC bypass protection verification."""

import sys
sys.path.insert(0, "/home/tacticalhavoc/agy2-projects/CapstoneProj")

from security.hmac_tokens import generate_approval_token, verify_approval_token
from mcp_server.server import handle_block_ip
import time

print("=" * 60)
print("TEST 1: Generate valid token and verify")
print("=" * 60)

ip_address = "10.0.0.5"
token = generate_approval_token(ip_address)
print(f"Generated token for IP {ip_address}: {token[:50]}...")

is_valid = verify_approval_token(token, ip_address)
print(f"Token verification result: {is_valid}")

if is_valid:
    print("✓ Valid token accepted")
else:
    print("✗ Valid token rejected")

print("\n" + "=" * 60)
print("TEST 2: Verify token with wrong IP binding")
print("=" * 60)

wrong_ip = "10.0.0.99"
is_valid_wrong_ip = verify_approval_token(token, wrong_ip)
print(f"Token verification with wrong IP {wrong_ip}: {is_valid_wrong_ip}")

if not is_valid_wrong_ip:
    print("✓ Wrong IP binding rejected")
else:
    print("✗ Wrong IP binding accepted (SECURITY ISSUE)")

print("\n" + "=" * 60)
print("TEST 3: Verify expired token")
print("=" * 60)

# Generate a token and wait for it to expire
print("Generating token and waiting 35 seconds for expiration...")
old_token = generate_approval_token(ip_address)
time.sleep(35)

is_valid_expired = verify_approval_token(old_token, ip_address, validity_window_seconds=30)
print(f"Expired token verification result: {is_valid_expired}")

if not is_valid_expired:
    print("✓ Expired token rejected")
else:
    print("✗ Expired token accepted (SECURITY ISSUE)")

print("\n" + "=" * 60)
print("TEST 4: Test handle_block_ip with expired token")
print("=" * 60)

# Test the actual MCP server function with expired token
result = handle_block_ip({
    "ip_address": ip_address,
    "human_approval_confirmed": True,
    "approval_token": old_token
})

print(f"handle_block_ip result: {result}")

if result["status"] == "failed" and "invalid" in result["error"].lower():
    print("✓ MCP server correctly rejects expired token")
else:
    print("✗ MCP server accepted expired token (SECURITY ISSUE)")

print("\n" + "=" * 60)
print("TEST 5: Test handle_block_ip with missing approval")
print("=" * 60)

result_no_approval = handle_block_ip({
    "ip_address": ip_address,
    "human_approval_confirmed": False,
    "approval_token": ""
})

print(f"handle_block_ip without approval result: {result_no_approval}")

if result_no_approval["status"] == "failed" and "missing" in result_no_approval["error"].lower():
    print("✓ MCP server correctly blocks missing human approval")
else:
    print("✗ MCP server bypassed human approval (SECURITY ISSUE)")

print("\n" + "=" * 60)
print("TEST 6: Test handle_block_ip with valid token")
print("=" * 60)

# Generate a fresh valid token
fresh_token = generate_approval_token(ip_address)
result_valid = handle_block_ip({
    "ip_address": ip_address,
    "human_approval_confirmed": True,
    "approval_token": fresh_token
})

print(f"handle_block_ip with valid token result: {result_valid}")

if result_valid["status"] == "success":
    print("✓ MCP server accepts valid token with approval")
else:
    print("Note: Valid token rejected (may be due to missing receiver connection)")

print("\n✓ HMAC bypass protection test complete")
