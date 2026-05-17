#!/usr/bin/env python3
"""
Rate Limiter — Brute Force & Abuse Protection
In-memory rate limiting with IP-based lockout and exponential backoff.
Author: Sunny Bhardwaj
"""

import time
from collections import defaultdict
from threading import Lock
from typing import Tuple


# Configuration
MAX_LOGIN_ATTEMPTS = 5          # Max failed attempts before lockout
MAX_MFA_ATTEMPTS = 3            # Max failed MFA attempts
LOCKOUT_DURATION = 300          # Base lockout in seconds (5 minutes)
ATTEMPT_WINDOW = 600            # Rolling window for attempt counting (10 min)
MAX_REQUESTS_PER_MINUTE = 20    # General rate limit per IP


class RateLimiter:
    """
    Thread-safe in-memory rate limiter.
    Tracks failed attempts per IP and per username.
    Implements exponential backoff for repeat offenders.
    """

    def __init__(self):
        self._lock = Lock()
        # {ip: {"attempts": int, "lockout_until": float, "history": [timestamps]}}
        self._ip_attempts = defaultdict(lambda: {
            "attempts": 0,
            "lockout_until": 0,
            "history": [],
            "lockout_count": 0
        })
        # {username: {"attempts": int, "lockout_until": float}}
        self._user_attempts = defaultdict(lambda: {
            "attempts": 0,
            "lockout_until": 0,
            "lockout_count": 0
        })
        # General request rate limiting
        self._request_counts = defaultdict(list)

    # -------------------------------------------------------------------------
    # Login Rate Limiting
    # -------------------------------------------------------------------------

    def check_login_allowed(self, ip: str, username: str) -> Tuple[bool, str]:
        """
        Check if a login attempt is allowed for this IP and username.

        Returns:
            (allowed: bool, reason: str)
        """
        with self._lock:
            now = time.time()

            # Check IP lockout
            ip_data = self._ip_attempts[ip]
            if ip_data["lockout_until"] > now:
                remaining = int(ip_data["lockout_until"] - now)
                return False, f"IP locked out. Try again in {remaining} seconds."

            # Check username lockout
            user_data = self._user_attempts[username]
            if user_data["lockout_until"] > now:
                remaining = int(user_data["lockout_until"] - now)
                return False, f"Account temporarily locked. Try again in {remaining} seconds."

            # Clean old attempts outside the window
            ip_data["history"] = [t for t in ip_data["history"]
                                   if now - t < ATTEMPT_WINDOW]

            return True, "allowed"

    def record_failed_login(self, ip: str, username: str) -> dict:
        """
        Record a failed login attempt and apply lockout if threshold exceeded.

        Returns:
            dict with locked status and remaining attempts
        """
        with self._lock:
            now = time.time()

            # Update IP tracking
            ip_data = self._ip_attempts[ip]
            ip_data["attempts"] += 1
            ip_data["history"].append(now)

            # Update username tracking
            user_data = self._user_attempts[username]
            user_data["attempts"] += 1

            result = {
                "ip_attempts": ip_data["attempts"],
                "user_attempts": user_data["attempts"],
                "ip_locked": False,
                "user_locked": False,
                "remaining_attempts": max(0, MAX_LOGIN_ATTEMPTS - user_data["attempts"])
            }

            # Apply IP lockout with exponential backoff
            if ip_data["attempts"] >= MAX_LOGIN_ATTEMPTS:
                ip_data["lockout_count"] += 1
                lockout_time = LOCKOUT_DURATION * (2 ** (ip_data["lockout_count"] - 1))
                lockout_time = min(lockout_time, 86400)  # Cap at 24 hours
                ip_data["lockout_until"] = now + lockout_time
                ip_data["attempts"] = 0
                result["ip_locked"] = True
                result["ip_lockout_seconds"] = int(lockout_time)

            # Apply username lockout
            if user_data["attempts"] >= MAX_LOGIN_ATTEMPTS:
                user_data["lockout_count"] += 1
                lockout_time = LOCKOUT_DURATION * (2 ** (user_data["lockout_count"] - 1))
                lockout_time = min(lockout_time, 86400)
                user_data["lockout_until"] = now + lockout_time
                user_data["attempts"] = 0
                result["user_locked"] = True
                result["user_lockout_seconds"] = int(lockout_time)

            return result

    def record_successful_login(self, ip: str, username: str):
        """Reset attempt counters on successful login."""
        with self._lock:
            self._ip_attempts[ip]["attempts"] = 0
            self._ip_attempts[ip]["history"] = []
            self._user_attempts[username]["attempts"] = 0

    # -------------------------------------------------------------------------
    # MFA Rate Limiting
    # -------------------------------------------------------------------------

    def check_mfa_allowed(self, user_id: str) -> Tuple[bool, str]:
        """Check if MFA attempt is allowed for this user."""
        with self._lock:
            now = time.time()
            key = f"mfa_{user_id}"
            data = self._user_attempts[key]

            if data["lockout_until"] > now:
                remaining = int(data["lockout_until"] - now)
                return False, f"MFA locked. Try again in {remaining} seconds."

            return True, "allowed"

    def record_failed_mfa(self, user_id: str) -> dict:
        """Record a failed MFA attempt."""
        with self._lock:
            now = time.time()
            key = f"mfa_{user_id}"
            data = self._user_attempts[key]
            data["attempts"] += 1

            result = {
                "attempts": data["attempts"],
                "locked": False,
                "remaining_attempts": max(0, MAX_MFA_ATTEMPTS - data["attempts"])
            }

            if data["attempts"] >= MAX_MFA_ATTEMPTS:
                data["lockout_until"] = now + LOCKOUT_DURATION
                data["attempts"] = 0
                result["locked"] = True
                result["lockout_seconds"] = LOCKOUT_DURATION

            return result

    def record_successful_mfa(self, user_id: str):
        """Reset MFA attempt counter on success."""
        with self._lock:
            key = f"mfa_{user_id}"
            self._user_attempts[key]["attempts"] = 0

    # -------------------------------------------------------------------------
    # General Request Rate Limiting
    # -------------------------------------------------------------------------

    def check_request_allowed(self, ip: str) -> Tuple[bool, str]:
        """
        General rate limiter — max requests per minute per IP.
        Prevents API abuse and enumeration attacks.
        """
        with self._lock:
            now = time.time()
            window_start = now - 60  # 1 minute window

            # Clean old requests
            self._request_counts[ip] = [
                t for t in self._request_counts[ip] if t > window_start
            ]

            if len(self._request_counts[ip]) >= MAX_REQUESTS_PER_MINUTE:
                return False, f"Rate limit exceeded. Max {MAX_REQUESTS_PER_MINUTE} requests per minute."

            self._request_counts[ip].append(now)
            return True, "allowed"

    def get_status(self, ip: str, username: str) -> dict:
        """Get current rate limit status for an IP and username."""
        with self._lock:
            now = time.time()
            ip_data = self._ip_attempts[ip]
            user_data = self._user_attempts[username]

            return {
                "ip": ip,
                "username": username,
                "ip_locked": ip_data["lockout_until"] > now,
                "ip_lockout_remaining": max(0, int(ip_data["lockout_until"] - now)),
                "user_locked": user_data["lockout_until"] > now,
                "user_lockout_remaining": max(0, int(user_data["lockout_until"] - now)),
                "ip_attempts": ip_data["attempts"],
                "user_attempts": user_data["attempts"]
            }


# Singleton instance
rate_limiter = RateLimiter()
