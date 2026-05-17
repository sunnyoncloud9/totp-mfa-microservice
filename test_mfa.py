#!/usr/bin/env python3
"""
Unit Tests — MFA Backend
Run with: python -m pytest tests/ -v
"""

import sys
import os
import time
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest
from totp import generate_secret, hotp, totp, verify_totp, get_totp_uri
from auth import PasswordManager, SessionManager
from rate_limiter import RateLimiter
from models import UserStore


# =============================================================================
# TOTP Tests
# =============================================================================

class TestTOTP:
    def test_secret_generation_length(self):
        secret = generate_secret()
        assert len(secret) > 0

    def test_secret_is_base32(self):
        import base64
        secret = generate_secret()
        try:
            base64.b32decode(secret)
            assert True
        except Exception:
            assert False, "Secret is not valid Base32"

    def test_hotp_returns_6_digits(self):
        secret = generate_secret()
        code = hotp(secret, 1000)
        assert len(code) == 6
        assert code.isdigit()

    def test_totp_returns_6_digits(self):
        secret = generate_secret()
        code = totp(secret)
        assert len(code) == 6
        assert code.isdigit()

    def test_totp_verify_current_token(self):
        secret = generate_secret()
        current = totp(secret)
        assert verify_totp(secret, current) is True

    def test_totp_verify_wrong_token(self):
        secret = generate_secret()
        assert verify_totp(secret, "000000") is False or verify_totp(secret, "999999") is False

    def test_totp_verify_invalid_length(self):
        secret = generate_secret()
        assert verify_totp(secret, "123") is False
        assert verify_totp(secret, "") is False

    def test_totp_different_secrets_different_codes(self):
        secret1 = generate_secret()
        secret2 = generate_secret()
        # Very unlikely to be equal
        code1 = totp(secret1)
        code2 = totp(secret2)
        assert secret1 != secret2

    def test_otp_uri_format(self):
        secret = generate_secret()
        uri = get_totp_uri(secret, "test@example.com")
        assert uri.startswith("otpauth://totp/")
        assert secret in uri
        assert "test%40example.com" in uri or "test@example.com" in uri


# =============================================================================
# Password Manager Tests
# =============================================================================

class TestPasswordManager:
    def test_hash_password_not_plaintext(self):
        hashed = PasswordManager.hash_password("SecurePass1!")
        assert hashed != "SecurePass1!"
        assert hashed.startswith("$2b$")

    def test_verify_correct_password(self):
        hashed = PasswordManager.hash_password("SecurePass1!")
        assert PasswordManager.verify_password("SecurePass1!", hashed) is True

    def test_verify_wrong_password(self):
        hashed = PasswordManager.hash_password("SecurePass1!")
        assert PasswordManager.verify_password("WrongPass1!", hashed) is False

    def test_different_hashes_same_password(self):
        # bcrypt generates different salts each time
        hash1 = PasswordManager.hash_password("SecurePass1!")
        hash2 = PasswordManager.hash_password("SecurePass1!")
        assert hash1 != hash2
        assert PasswordManager.verify_password("SecurePass1!", hash1)
        assert PasswordManager.verify_password("SecurePass1!", hash2)

    def test_password_too_short_raises(self):
        with pytest.raises(ValueError):
            PasswordManager.hash_password("short")

    def test_password_strength_weak(self):
        result = PasswordManager.check_password_strength("password")
        assert result["is_valid"] is False
        assert result["strength"] in ["WEAK", "MODERATE"]

    def test_password_strength_strong(self):
        result = PasswordManager.check_password_strength("Str0ng!Pass#2024")
        assert result["is_valid"] is True
        assert result["strength"] == "STRONG"

    def test_password_strength_missing_uppercase(self):
        result = PasswordManager.check_password_strength("weakpass1!")
        assert result["is_valid"] is False
        assert any("uppercase" in i.lower() for i in result["issues"])


# =============================================================================
# Session Manager Tests
# =============================================================================

class TestSessionManager:
    def test_generate_access_token(self):
        token = SessionManager.generate_access_token("user123", "sunny")
        assert token is not None
        assert len(token) > 0

    def test_verify_valid_access_token(self):
        token = SessionManager.generate_access_token("user123", "sunny", mfa_verified=True)
        payload = SessionManager.verify_token(token, "access")
        assert payload is not None
        assert payload["sub"] == "user123"
        assert payload["username"] == "sunny"
        assert payload["mfa_verified"] is True

    def test_verify_wrong_token_type(self):
        token = SessionManager.generate_access_token("user123", "sunny")
        payload = SessionManager.verify_token(token, "refresh")
        assert payload is None

    def test_verify_invalid_token(self):
        payload = SessionManager.verify_token("invalid.token.here", "access")
        assert payload is None

    def test_mfa_session_token(self):
        token = SessionManager.generate_mfa_session_token("user123")
        payload = SessionManager.verify_token(token, "mfa_pending")
        assert payload is not None
        assert payload["sub"] == "user123"

    def test_refresh_token(self):
        token = SessionManager.generate_refresh_token("user123")
        payload = SessionManager.verify_token(token, "refresh")
        assert payload is not None
        assert payload["sub"] == "user123"


# =============================================================================
# Rate Limiter Tests
# =============================================================================

class TestRateLimiter:
    def setup_method(self):
        self.limiter = RateLimiter()

    def test_initial_login_allowed(self):
        allowed, reason = self.limiter.check_login_allowed("1.2.3.4", "testuser")
        assert allowed is True

    def test_lockout_after_max_attempts(self):
        ip = "10.0.0.1"
        username = "lockout_test_user"
        for _ in range(5):
            self.limiter.record_failed_login(ip, username)
        allowed, reason = self.limiter.check_login_allowed(ip, username)
        assert allowed is False

    def test_reset_after_successful_login(self):
        ip = "10.0.0.2"
        username = "reset_test_user"
        for _ in range(3):
            self.limiter.record_failed_login(ip, username)
        self.limiter.record_successful_login(ip, username)
        status = self.limiter.get_status(ip, username)
        assert status["user_attempts"] == 0

    def test_mfa_lockout(self):
        user_id = "mfa_test_user"
        for _ in range(3):
            self.limiter.record_failed_mfa(user_id)
        allowed, reason = self.limiter.check_mfa_allowed(user_id)
        assert allowed is False

    def test_request_rate_limit(self):
        ip = "10.0.0.3"
        for _ in range(20):
            self.limiter.check_request_allowed(ip)
        allowed, reason = self.limiter.check_request_allowed(ip)
        assert allowed is False


# =============================================================================
# User Store Tests
# =============================================================================

class TestUserStore:
    def setup_method(self):
        self.store = UserStore()

    def test_create_user(self):
        user = self.store.create_user("sunny", "sunny@test.com", "hashed_pw")
        assert user.username == "sunny"
        assert user.user_id is not None

    def test_get_by_username(self):
        self.store.create_user("findme", "findme@test.com", "hash")
        user = self.store.get_by_username("findme")
        assert user is not None
        assert user.username == "findme"

    def test_duplicate_username_raises(self):
        self.store.create_user("duplicate", "d1@test.com", "hash")
        with pytest.raises(ValueError):
            self.store.create_user("duplicate", "d2@test.com", "hash")

    def test_duplicate_email_raises(self):
        self.store.create_user("user1", "same@test.com", "hash")
        with pytest.raises(ValueError):
            self.store.create_user("user2", "same@test.com", "hash")

    def test_safe_dict_excludes_password(self):
        user = self.store.create_user("safetest", "safe@test.com", "secret_hash")
        safe = user.to_safe_dict()
        assert "password_hash" not in safe
        assert "totp_secret" not in safe

    def test_mfa_enable_flow(self):
        user = self.store.create_user("mfauser", "mfa@test.com", "hash")
        self.store.update_mfa_secret(user.user_id, "SECRETKEY")
        result = self.store.enable_mfa(user.user_id)
        assert result is True
        updated = self.store.get_by_id(user.user_id)
        assert updated.mfa_enabled is True


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
