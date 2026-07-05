import os
import hmac
import hashlib
import time
import base64

# Shared secret for signing human approval tokens, loaded from env
SECRET_KEY = os.getenv("AISIEM_SIGNING_SECRET", "default-cyber-siem-signing-key-2026")

def generate_approval_token(ip_address: str) -> str:
    """
    Generates a cryptographically signed short-lived token bound to the IP address.
    Format: base64(ip_address:timestamp:signature)
    """
    timestamp = int(time.time())
    message = f"{ip_address}:{timestamp}"
    signature = hmac.new(SECRET_KEY.encode(), message.encode(), hashlib.sha256).hexdigest()
    raw_token = f"{ip_address}:{timestamp}:{signature}"
    return base64.b64encode(raw_token.encode()).decode()

def verify_approval_token(token: str, ip_address: str, validity_window_seconds: int = 30) -> bool:
    """
    Verifies that the token:
    1. Has a valid cryptographic signature matching the shared secret.
    2. Is bound to the requested target IP address.
    3. Has not expired (default validity window of 30 seconds).
    """
    if not token:
        return False
    try:
        decoded = base64.b64decode(token.encode()).decode()
        parts = decoded.split(":")
        if len(parts) != 3:
            return False
        
        token_ip, token_timestamp, token_sig = parts
        
        # 1. Verify IP binding
        if token_ip != ip_address:
            return False
            
        # 2. Verify timestamp expiration
        now = int(time.time())
        token_time = int(token_timestamp)
        if abs(now - token_time) > validity_window_seconds:
            return False
            
        # 3. Verify cryptographic signature
        message = f"{token_ip}:{token_timestamp}"
        expected_sig = hmac.new(SECRET_KEY.encode(), message.encode(), hashlib.sha256).hexdigest()
        
        return hmac.compare_digest(expected_sig, token_sig)
    except Exception:
        return False
