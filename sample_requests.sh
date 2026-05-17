# MFA Backend — Sample API Requests
# Use with curl or import into Postman/Insomnia

# ============================================================
# 1. Health Check
# ============================================================
curl http://localhost:5000/health


# ============================================================
# 2. Register a New User
# ============================================================
curl -X POST http://localhost:5000/auth/register \
  -H "Content-Type: application/json" \
  -d '{
    "username": "sunny",
    "email": "sunny@example.com",
    "password": "SecurePass1!"
  }'


# ============================================================
# 3. Login (Step 1 — Password)
# ============================================================
curl -X POST http://localhost:5000/auth/login \
  -H "Content-Type: application/json" \
  -d '{
    "username": "sunny",
    "password": "SecurePass1!"
  }'

# Response if MFA not enabled:
# { "access_token": "eyJ...", "refresh_token": "eyJ..." }

# Response if MFA enabled:
# { "mfa_required": true, "mfa_token": "eyJ..." }


# ============================================================
# 4. Setup MFA (Get QR Code)
# ============================================================
curl -X POST http://localhost:5000/auth/mfa/setup \
  -H "Authorization: Bearer <access_token>"

# Response includes:
# - secret: Base32 TOTP secret
# - qr_code: Base64 PNG image to display
# - otp_uri: otpauth:// URI


# ============================================================
# 5. Confirm MFA (Activate)
# ============================================================
curl -X POST http://localhost:5000/auth/mfa/confirm \
  -H "Authorization: Bearer <access_token>" \
  -H "Content-Type: application/json" \
  -d '{"totp_code": "123456"}'


# ============================================================
# 6. Login Step 2 — Verify TOTP
# ============================================================
curl -X POST http://localhost:5000/auth/mfa/verify \
  -H "Authorization: Bearer <mfa_token>" \
  -H "Content-Type: application/json" \
  -d '{"totp_code": "123456"}'


# ============================================================
# 7. Access Protected Profile
# ============================================================
curl http://localhost:5000/auth/profile \
  -H "Authorization: Bearer <access_token>"


# ============================================================
# 8. Get Current TOTP Status (Testing)
# ============================================================
curl http://localhost:5000/auth/totp/status \
  -H "Authorization: Bearer <access_token>"
