#!/usr/bin/env python3
"""
Auth Module — Password Hashing & Encrypted Session Management
Handles bcrypt password hashing and JWT token generation/validation.
Author: Sunny Bhardwaj
"""

import bcrypt
import jwt
import os
import hashlib
import hmac
from datetime import datetime, timezone, timedelta
from typing import Optional


# Load secret key from environment or generate a secure default
JWT_SECRET = os.environ.get("JWT_SECRET", os.urandom(32).hex())
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_MINUTES = 30
REFRESH_EXPIRY_DAYS = 7


class PasswordManager:
    """Handles secure password hashing and verification using bcrypt."""

    BCRYPT_ROUNDS = 12  # Industry standard — balances security and performance

    @staticmethod
    def hash_password(plain_password: str) -> str:
        """
        Hash a plaintext password using bcrypt with salt.

        Args:
            plain_password: User's plaintext password

        Returns:
            Bcrypt hashed password string
        """
        if not plain_password or len(plain_password) < 8:
            raise ValueError("Password must be at least 8 characters long")

        password_bytes = plain_password.encode("utf-8")
        salt = bcrypt.gensalt(rounds=PasswordManager.BCRYPT_ROUNDS)
        hashed = bcrypt.hashpw(password_bytes, salt)
        return hashed.decode("utf-8")

    @staticmethod
    def verify_password(plain_password: str, hashed_password: str) -> bool:
        """
        Securely verify a password against its bcrypt hash.
        Uses constant-time comparison to prevent timing attacks.

        Args:
            plain_password: User-provided plaintext password
            hashed_password: Stored bcrypt hash

        Returns:
            True if password matches, False otherwise
        """
        try:
            password_bytes = plain_password.encode("utf-8")
            hash_bytes = hashed_password.encode("utf-8")
            return bcrypt.checkpw(password_bytes, hash_bytes)
        except Exception:
            return False

    @staticmethod
    def check_password_strength(password: str) -> dict:
        """
        Validate password strength against security policy.

        Returns:
            dict with is_valid bool and list of failed requirements
        """
        issues = []

        if len(password) < 8:
            issues.append("Minimum 8 characters required")
        if not any(c.isupper() for c in password):
            issues.append("At least one uppercase letter required")
        if not any(c.islower() for c in password):
            issues.append("At least one lowercase letter required")
        if not any(c.isdigit() for c in password):
            issues.append("At least one number required")
        if not any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password):
            issues.append("At least one special character required")

        return {
            "is_valid": len(issues) == 0,
            "issues": issues,
            "strength": _calculate_strength(password)
        }


def _calculate_strength(password: str) -> str:
    score = 0
    if len(password) >= 12: score += 1
    if len(password) >= 16: score += 1
    if any(c.isupper() for c in password): score += 1
    if any(c.islower() for c in password): score += 1
    if any(c.isdigit() for c in password): score += 1
    if any(c in "!@#$%^&*()_+-=[]{}|;:,.<>?" for c in password): score += 1

    if score <= 2: return "WEAK"
    elif score <= 4: return "MODERATE"
    else: return "STRONG"


class SessionManager:
    """Handles JWT token generation and validation for encrypted sessions."""

    @staticmethod
    def generate_access_token(user_id: str, username: str,
                               mfa_verified: bool = False) -> str:
        """
        Generate a signed JWT access token.

        Args:
            user_id: Unique user identifier
            username: User's username
            mfa_verified: Whether MFA was completed

        Returns:
            Signed JWT token string
        """
        now = datetime.now(timezone.utc)
        payload = {
            "sub": user_id,
            "username": username,
            "mfa_verified": mfa_verified,
            "iat": now,
            "exp": now + timedelta(minutes=JWT_EXPIRY_MINUTES),
            "type": "access"
        }
        return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

    @staticmethod
    def generate_refresh_token(user_id: str) -> str:
        """Generate a long-lived refresh token."""
        now = datetime.now(timezone.utc)
        payload = {
            "sub": user_id,
            "iat": now,
            "exp": now + timedelta(days=REFRESH_EXPIRY_DAYS),
            "type": "refresh"
        }
        return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

    @staticmethod
    def verify_token(token: str, token_type: str = "access") -> Optional[dict]:
        """
        Verify and decode a JWT token.

        Args:
            token: JWT token string
            token_type: Expected token type ("access" or "refresh")

        Returns:
            Decoded payload dict if valid, None if invalid/expired
        """
        try:
            payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
            if payload.get("type") != token_type:
                return None
            return payload
        except jwt.ExpiredSignatureError:
            return None
        except jwt.InvalidTokenError:
            return None

    @staticmethod
    def generate_mfa_session_token(user_id: str) -> str:
        """
        Generate a short-lived token for the MFA verification step.
        Issued after password verification, before MFA completion.
        """
        now = datetime.now(timezone.utc)
        payload = {
            "sub": user_id,
            "iat": now,
            "exp": now + timedelta(minutes=5),  # 5 minutes to complete MFA
            "type": "mfa_pending"
        }
        return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)
