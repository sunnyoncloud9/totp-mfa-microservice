#!/usr/bin/env python3
"""
MFA Backend — Main Flask API
Custom Multi-Factor Authentication microservice with TOTP, bcrypt, JWT, and rate limiting.
Author: Sunny Bhardwaj
"""

from flask import Flask, request, jsonify
import qrcode
import io
import base64
from functools import wraps

from totp import generate_secret, totp, verify_totp, get_totp_uri, get_remaining_seconds
from auth import PasswordManager, SessionManager
from rate_limiter import rate_limiter
from models import user_store

app = Flask(__name__)
app.config["JSON_SORT_KEYS"] = False


# =============================================================================
# Helpers
# =============================================================================

def get_client_ip() -> str:
    """Extract real client IP, accounting for proxies."""
    return request.headers.get("X-Forwarded-For", request.remote_addr or "unknown").split(",")[0].strip()


def success(data: dict, status: int = 200):
    return jsonify({"success": True, **data}), status


def error(message: str, status: int = 400, details: dict = None):
    response = {"success": False, "error": message}
    if details:
        response["details"] = details
    return jsonify(response), status


def require_auth(f):
    """Decorator to require a valid access JWT token."""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return error("Missing or invalid Authorization header", 401)

        token = auth_header.split(" ")[1]
        payload = SessionManager.verify_token(token, "access")

        if not payload:
            return error("Invalid or expired token", 401)

        request.user_payload = payload
        return f(*args, **kwargs)
    return decorated


def require_mfa_session(f):
    """Decorator to require a valid MFA pending token."""
    @wraps(f)
    def decorated(*args, **kwargs):
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            return error("Missing MFA session token", 401)

        token = auth_header.split(" ")[1]
        payload = SessionManager.verify_token(token, "mfa_pending")

        if not payload:
            return error("Invalid or expired MFA session token", 401)

        request.mfa_payload = payload
        return f(*args, **kwargs)
    return decorated


# =============================================================================
# Routes
# =============================================================================

@app.route("/health", methods=["GET"])
def health():
    """Health check endpoint."""
    return success({
        "status": "healthy",
        "service": "MFA Backend",
        "version": "1.0.0"
    })


# -----------------------------------------------------------------------------
# User Registration
# -----------------------------------------------------------------------------

@app.route("/auth/register", methods=["POST"])
def register():
    """
    Register a new user.
    POST /auth/register
    Body: { "username": str, "email": str, "password": str }
    """
    ip = get_client_ip()

    # General rate limiting
    allowed, reason = rate_limiter.check_request_allowed(ip)
    if not allowed:
        return error(reason, 429)

    data = request.get_json()
    if not data:
        return error("Request body must be JSON")

    username = data.get("username", "").strip()
    email = data.get("email", "").strip().lower()
    password = data.get("password", "")

    # Validation
    if not all([username, email, password]):
        return error("username, email, and password are required")

    if len(username) < 3 or len(username) > 50:
        return error("Username must be between 3 and 50 characters")

    if "@" not in email:
        return error("Invalid email address")

    # Password strength check
    strength = PasswordManager.check_password_strength(password)
    if not strength["is_valid"]:
        return error("Password does not meet requirements", details={
            "issues": strength["issues"],
            "strength": strength["strength"]
        })

    # Create user
    try:
        password_hash = PasswordManager.hash_password(password)
        user = user_store.create_user(username, email, password_hash)
    except ValueError as e:
        return error(str(e), 409)

    return success({
        "message": "User registered successfully",
        "user": user.to_safe_dict(),
        "next_step": "Enable MFA via POST /auth/mfa/setup"
    }, 201)


# -----------------------------------------------------------------------------
# Login — Step 1: Password Verification
# -----------------------------------------------------------------------------

@app.route("/auth/login", methods=["POST"])
def login():
    """
    Step 1 of 2FA login — verify password.
    POST /auth/login
    Body: { "username": str, "password": str }
    Returns: MFA session token if MFA enabled, access token if MFA not enabled
    """
    ip = get_client_ip()

    # Rate limiting checks
    allowed, reason = rate_limiter.check_request_allowed(ip)
    if not allowed:
        return error(reason, 429)

    data = request.get_json()
    if not data:
        return error("Request body must be JSON")

    username = data.get("username", "").strip()
    password = data.get("password", "")

    if not username or not password:
        return error("username and password are required")

    # Check if login is allowed (not locked out)
    allowed, reason = rate_limiter.check_login_allowed(ip, username)
    if not allowed:
        return error(reason, 429)

    # Lookup user
    user = user_store.get_by_username(username)

    # Always run password check to prevent timing attacks
    dummy_hash = "$2b$12$invalidhashfortimingnormalization.padding"
    stored_hash = user.password_hash if user else dummy_hash
    password_valid = PasswordManager.verify_password(password, stored_hash)

    if not user or not password_valid:
        result = rate_limiter.record_failed_login(ip, username)
        msg = "Invalid username or password"
        if result.get("user_locked") or result.get("ip_locked"):
            msg = "Too many failed attempts. Account temporarily locked."
        return error(msg, 401, {
            "remaining_attempts": result.get("remaining_attempts", 0)
        })

    if not user.is_active:
        return error("Account is disabled", 403)

    rate_limiter.record_successful_login(ip, username)
    user_store.update_last_login(user.user_id)

    # If MFA is enabled, return a short-lived MFA session token
    if user.mfa_enabled:
        mfa_token = SessionManager.generate_mfa_session_token(user.user_id)
        return success({
            "message": "Password verified. Complete MFA to continue.",
            "mfa_required": True,
            "mfa_token": mfa_token,
            "next_step": "POST /auth/mfa/verify with your TOTP code"
        })

    # MFA not enabled — issue full access token
    access_token = SessionManager.generate_access_token(user.user_id, user.username, mfa_verified=False)
    refresh_token = SessionManager.generate_refresh_token(user.user_id)

    return success({
        "message": "Login successful",
        "mfa_required": False,
        "access_token": access_token,
        "refresh_token": refresh_token,
        "user": user.to_safe_dict()
    })


# -----------------------------------------------------------------------------
# MFA Setup
# -----------------------------------------------------------------------------

@app.route("/auth/mfa/setup", methods=["POST"])
@require_auth
def mfa_setup():
    """
    Generate a TOTP secret and QR code for authenticator app enrollment.
    POST /auth/mfa/setup
    Headers: Authorization: Bearer <access_token>
    """
    user_id = request.user_payload["sub"]
    user = user_store.get_by_id(user_id)

    if not user:
        return error("User not found", 404)

    if user.mfa_enabled:
        return error("MFA is already enabled for this account", 409)

    # Generate new TOTP secret
    secret = generate_secret()
    user_store.update_mfa_secret(user_id, secret)

    # Generate OTP URI for QR code
    otp_uri = get_totp_uri(secret, user.email, issuer="MFA-Backend")

    # Generate QR code as base64 image
    qr_image = qrcode.make(otp_uri)
    buffer = io.BytesIO()
    qr_image.save(buffer, format="PNG")
    qr_base64 = base64.b64encode(buffer.getvalue()).decode("utf-8")

    return success({
        "message": "Scan the QR code with Google Authenticator or Authy",
        "secret": secret,
        "otp_uri": otp_uri,
        "qr_code": f"data:image/png;base64,{qr_base64}",
        "next_step": "POST /auth/mfa/confirm with a TOTP code to activate MFA"
    })


# -----------------------------------------------------------------------------
# MFA Confirm (Activate)
# -----------------------------------------------------------------------------

@app.route("/auth/mfa/confirm", methods=["POST"])
@require_auth
def mfa_confirm():
    """
    Confirm TOTP setup by verifying first code from authenticator app.
    POST /auth/mfa/confirm
    Body: { "totp_code": str }
    """
    ip = get_client_ip()
    user_id = request.user_payload["sub"]
    user = user_store.get_by_id(user_id)

    if not user or not user.totp_secret:
        return error("MFA setup not initiated. Call /auth/mfa/setup first.", 400)

    if user.mfa_enabled:
        return error("MFA is already enabled", 409)

    data = request.get_json()
    totp_code = data.get("totp_code", "").strip()

    if not totp_code:
        return error("totp_code is required")

    # Check MFA rate limit
    allowed, reason = rate_limiter.check_mfa_allowed(user_id)
    if not allowed:
        return error(reason, 429)

    if not verify_totp(user.totp_secret, totp_code):
        result = rate_limiter.record_failed_mfa(user_id)
        return error("Invalid TOTP code", 401, {
            "remaining_attempts": result.get("remaining_attempts", 0)
        })

    rate_limiter.record_successful_mfa(user_id)
    user_store.enable_mfa(user_id)

    return success({
        "message": "MFA enabled successfully! Your account is now protected with 2FA.",
        "mfa_enabled": True
    })


# -----------------------------------------------------------------------------
# MFA Verify — Step 2 of Login
# -----------------------------------------------------------------------------

@app.route("/auth/mfa/verify", methods=["POST"])
@require_mfa_session
def mfa_verify():
    """
    Step 2 of 2FA login — verify TOTP code.
    POST /auth/mfa/verify
    Headers: Authorization: Bearer <mfa_token>
    Body: { "totp_code": str }
    """
    user_id = request.mfa_payload["sub"]
    user = user_store.get_by_id(user_id)

    if not user:
        return error("User not found", 404)

    data = request.get_json()
    totp_code = data.get("totp_code", "").strip()

    if not totp_code:
        return error("totp_code is required")

    # Check MFA rate limit
    allowed, reason = rate_limiter.check_mfa_allowed(user_id)
    if not allowed:
        return error(reason, 429)

    if not verify_totp(user.totp_secret, totp_code):
        result = rate_limiter.record_failed_mfa(user_id)
        return error("Invalid TOTP code", 401, {
            "remaining_attempts": result.get("remaining_attempts", 0)
        })

    rate_limiter.record_successful_mfa(user_id)
    user_store.update_last_login(user_id)

    # Issue full access token with MFA verified flag
    access_token = SessionManager.generate_access_token(user_id, user.username, mfa_verified=True)
    refresh_token = SessionManager.generate_refresh_token(user_id)

    return success({
        "message": "MFA verified. Login complete.",
        "access_token": access_token,
        "refresh_token": refresh_token,
        "user": user.to_safe_dict()
    })


# -----------------------------------------------------------------------------
# Protected Profile Endpoint (Demo)
# -----------------------------------------------------------------------------

@app.route("/auth/profile", methods=["GET"])
@require_auth
def profile():
    """
    Protected endpoint — requires valid JWT with MFA verified.
    GET /auth/profile
    Headers: Authorization: Bearer <access_token>
    """
    payload = request.user_payload
    user = user_store.get_by_id(payload["sub"])

    if not user:
        return error("User not found", 404)

    return success({
        "user": user.to_safe_dict(),
        "session": {
            "mfa_verified": payload.get("mfa_verified", False),
            "token_type": "access"
        }
    })


# -----------------------------------------------------------------------------
# TOTP Info Endpoint
# -----------------------------------------------------------------------------

@app.route("/auth/totp/status", methods=["GET"])
@require_auth
def totp_status():
    """Returns current TOTP token and time remaining (for testing)."""
    user_id = request.user_payload["sub"]
    user = user_store.get_by_id(user_id)

    if not user or not user.totp_secret:
        return error("MFA not set up", 400)

    return success({
        "current_token": totp(user.totp_secret),
        "seconds_remaining": get_remaining_seconds(),
        "mfa_enabled": user.mfa_enabled
    })


# =============================================================================
# Error Handlers
# =============================================================================

@app.errorhandler(404)
def not_found(e):
    return error("Endpoint not found", 404)


@app.errorhandler(405)
def method_not_allowed(e):
    return error("Method not allowed", 405)


@app.errorhandler(500)
def internal_error(e):
    return error("Internal server error", 500)


if __name__ == "__main__":
    print("\n🛡️  MFA Backend Service Starting...")
    print("📍 Running at: http://localhost:5000")
    print("📋 Endpoints:")
    print("   POST /auth/register      - Register new user")
    print("   POST /auth/login         - Step 1: Password verification")
    print("   POST /auth/mfa/setup     - Generate TOTP secret + QR code")
    print("   POST /auth/mfa/confirm   - Activate MFA")
    print("   POST /auth/mfa/verify    - Step 2: Verify TOTP code")
    print("   GET  /auth/profile       - Protected profile endpoint")
    print("   GET  /health             - Health check\n")
    app.run(debug=True, host="0.0.0.0", port=5000)
