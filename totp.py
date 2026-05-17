#!/usr/bin/env python3
"""
TOTP Engine — Built from Scratch
RFC 6238 compliant Time-Based One-Time Password implementation.
Author: Sunny Bhardwaj
"""

import hmac
import hashlib
import time
import struct
import base64
import os
import urllib.parse


def generate_secret(length: int = 32) -> str:
    """
    Generate a cryptographically secure Base32 secret key.
    Used for TOTP seed shared between server and authenticator app.
    """
    random_bytes = os.urandom(length)
    return base64.b32encode(random_bytes).decode("utf-8")


def hotp(secret: str, counter: int, digits: int = 6) -> str:
    """
    HMAC-Based One-Time Password (RFC 4226).
    This is the core algorithm TOTP is built on top of.

    Args:
        secret: Base32-encoded shared secret
        counter: 8-byte counter value
        digits: Number of OTP digits (default: 6)

    Returns:
        OTP string padded to `digits` length
    """
    # Decode Base32 secret to raw bytes
    key = base64.b32decode(secret.upper())

    # Pack counter as big-endian 8-byte integer
    counter_bytes = struct.pack(">Q", counter)

    # Compute HMAC-SHA1
    hmac_hash = hmac.new(key, counter_bytes, hashlib.sha1).digest()

    # Dynamic truncation — extract 4 bytes from the hash
    offset = hmac_hash[-1] & 0x0F
    truncated = hmac_hash[offset:offset + 4]

    # Convert to integer and mask the most significant bit
    code = struct.unpack(">I", truncated)[0] & 0x7FFFFFFF

    # Reduce to desired number of digits
    otp = code % (10 ** digits)

    return str(otp).zfill(digits)


def totp(secret: str, digits: int = 6, interval: int = 30) -> str:
    """
    Time-Based One-Time Password (RFC 6238).
    Uses current Unix time divided by interval as the counter.

    Args:
        secret: Base32-encoded shared secret
        digits: Number of OTP digits (default: 6)
        interval: Time step in seconds (default: 30)

    Returns:
        Current TOTP code as string
    """
    counter = int(time.time()) // interval
    return hotp(secret, counter, digits)


def verify_totp(secret: str, token: str, digits: int = 6,
                interval: int = 30, window: int = 1) -> bool:
    """
    Verify a TOTP token with a time window for clock drift tolerance.

    Args:
        secret: Base32-encoded shared secret
        token: Token provided by user
        digits: Number of OTP digits
        interval: Time step in seconds
        window: Number of intervals to check before/after current time

    Returns:
        True if token is valid, False otherwise
    """
    if not token or len(token) != digits:
        return False

    current_counter = int(time.time()) // interval

    # Check current time window plus drift tolerance
    for delta in range(-window, window + 1):
        expected = hotp(secret, current_counter + delta, digits)
        if hmac.compare_digest(expected, str(token).zfill(digits)):
            return True

    return False


def get_totp_uri(secret: str, username: str,
                 issuer: str = "MFA-Backend", digits: int = 6,
                 interval: int = 30) -> str:
    """
    Generate otpauth URI for QR code generation.
    Compatible with Google Authenticator, Authy, and other TOTP apps.

    Args:
        secret: Base32-encoded shared secret
        username: User's email or username
        issuer: Application name shown in authenticator app
        digits: Number of OTP digits
        interval: Time step in seconds

    Returns:
        otpauth:// URI string
    """
    label = urllib.parse.quote(f"{issuer}:{username}")
    params = {
        "secret": secret,
        "issuer": issuer,
        "algorithm": "SHA1",
        "digits": digits,
        "period": interval
    }
    query = urllib.parse.urlencode(params)
    return f"otpauth://totp/{label}?{query}"


def get_remaining_seconds(interval: int = 30) -> int:
    """Returns seconds remaining until current TOTP token expires."""
    return interval - (int(time.time()) % interval)


if __name__ == "__main__":
    # Demo
    print("=== TOTP Engine Demo ===")
    secret = generate_secret()
    print(f"Generated Secret : {secret}")
    print(f"Current TOTP     : {totp(secret)}")
    print(f"Time Remaining   : {get_remaining_seconds()}s")
    print(f"OTP Auth URI     : {get_totp_uri(secret, 'sunny@example.com')}")
