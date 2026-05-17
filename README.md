# 🔐 Custom MFA Backend — TOTP Authentication Microservice

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://python.org)
[![Flask](https://img.shields.io/badge/Flask-3.0+-green.svg)](https://flask.palletsprojects.com)
[![Security](https://img.shields.io/badge/RFC-6238%20TOTP-red.svg)](https://tools.ietf.org/html/rfc6238)
[![License](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

> A production-grade Multi-Factor Authentication (MFA) backend microservice built from scratch — featuring RFC 6238 TOTP, bcrypt password hashing, JWT session management, and brute force protection.

---

## 📌 Overview

This microservice implements the full **Two-Factor Authentication (2FA)** flow used by applications like Google Authenticator and Authy — built entirely from cryptographic primitives rather than relying on third-party MFA libraries.

It demonstrates deep understanding of **identity security**, **secure coding practices**, and **authentication architecture** — directly applicable to AppSec and DevSecOps roles.

---

## 🏗️ Architecture

```
mfa-backend/
├── app.py              # Flask REST API — all endpoints
├── totp.py             # TOTP engine (RFC 6238) built from scratch
├── auth.py             # bcrypt password hashing + JWT session management
├── rate_limiter.py     # Brute force protection + IP/user lockout
├── models.py           # User data models and in-memory store
├── requirements.txt    # Dependencies
├── sample_requests.sh  # Example curl commands
└── tests/
    └── test_mfa.py     # Full unit test suite
```

---

## 🔑 Security Features

| Feature | Implementation |
|---------|---------------|
| **TOTP Algorithm** | RFC 6238 — built from HMAC-SHA1 + dynamic truncation |
| **Password Hashing** | bcrypt with 12 salt rounds |
| **Session Tokens** | Signed JWT (HS256) with expiry |
| **MFA Session** | Short-lived 5-min pending token between auth steps |
| **Brute Force Protection** | IP + username lockout with exponential backoff |
| **Rate Limiting** | 20 requests/min per IP, 5 login attempts before lockout |
| **Timing Attack Prevention** | Constant-time password comparison |
| **Clock Drift Tolerance** | ±1 interval window for TOTP verification |

---

## 🔄 Authentication Flow

```
User                    MFA Backend
 |                           |
 |-- POST /auth/login ------>|  Step 1: Verify password
 |<-- mfa_token -------------|  Short-lived 5-min token
 |                           |
 |-- POST /auth/mfa/verify ->|  Step 2: Verify TOTP code
 |<-- access_token + refresh |  Full JWT session issued
 |                           |
 |-- GET /auth/profile ----->|  Access protected resources
 |<-- user data --------------|
```

---

## 🚀 Quick Start

### 1. Clone the Repository
```bash
git clone https://github.com/sunnyoncloud9/mfa-backend.git
cd mfa-backend
```

### 2. Install Dependencies
```bash
pip install -r requirements.txt
```

### 3. Run the Server
```bash
python app.py
```
Server starts at `http://localhost:5000`

---

## 📡 API Endpoints

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/health` | Service health check | No |
| POST | `/auth/register` | Register new user | No |
| POST | `/auth/login` | Step 1 — Verify password | No |
| POST | `/auth/mfa/setup` | Generate TOTP secret + QR code | Access Token |
| POST | `/auth/mfa/confirm` | Activate MFA with first TOTP code | Access Token |
| POST | `/auth/mfa/verify` | Step 2 — Verify TOTP code | MFA Token |
| GET | `/auth/profile` | Protected user profile | Access Token |
| GET | `/auth/totp/status` | Current TOTP code + timer | Access Token |

---

## 💻 Usage Examples

### Register
```bash
curl -X POST http://localhost:5000/auth/register \
  -H "Content-Type: application/json" \
  -d '{"username": "sunny", "email": "sunny@example.com", "password": "SecurePass1!"}'
```

### Login
```bash
curl -X POST http://localhost:5000/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username": "sunny", "password": "SecurePass1!"}'
```

### Setup MFA
```bash
curl -X POST http://localhost:5000/auth/mfa/setup \
  -H "Authorization: Bearer <access_token>"
```

### Verify TOTP (Step 2 Login)
```bash
curl -X POST http://localhost:5000/auth/mfa/verify \
  -H "Authorization: Bearer <mfa_token>" \
  -H "Content-Type: application/json" \
  -d '{"totp_code": "123456"}'
```

---

## 🔬 How TOTP Works (Built From Scratch)

```python
# 1. Get current time counter
counter = int(time.time()) // 30  # 30-second window

# 2. Compute HMAC-SHA1
hmac_hash = hmac.new(secret_key, counter_as_bytes, sha1).digest()

# 3. Dynamic truncation — extract 4 bytes
offset = hmac_hash[-1] & 0x0F
truncated = hmac_hash[offset:offset + 4]

# 4. Convert to 6-digit code
code = struct.unpack(">I", truncated)[0] & 0x7FFFFFFF
otp = code % 1_000_000  # 6 digits
```

This is the exact algorithm defined in RFC 6238, implemented without any TOTP libraries.

---

## 🧪 Running Tests

```bash
pip install pytest
python -m pytest tests/ -v
```

**Test Coverage:**
- ✅ TOTP generation and verification
- ✅ Password hashing and verification
- ✅ JWT token generation and validation
- ✅ Rate limiter and lockout logic
- ✅ User store CRUD operations

---

## 🛡️ Security Considerations

**What this project demonstrates:**
- Building cryptographic authentication from primitives
- Defense against brute force and credential stuffing
- Secure session management with short-lived tokens
- Separation of auth steps (password → MFA → full session)
- Timing attack prevention with constant-time comparison

**Production hardening to add:**
- Replace in-memory store with PostgreSQL + encrypted TOTP secrets
- Add HTTPS/TLS termination
- Store JWT secret in HashiCorp Vault or AWS Secrets Manager
- Add Redis for distributed rate limiting
- Implement TOTP backup codes

---

## 👤 Author

**Sunny Bhardwaj** — Security Engineer
- 🔗 [LinkedIn](https://www.linkedin.com/in/bhardwajsunny/)
- 💻 [GitHub](https://github.com/sunnyoncloud9)
- 📧 sunnyoncloud09@gmail.com
- 🏅 CySA+ | Security+ | AZ-500 | AWS SAA-C03

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

*Built to demonstrate real-world identity security architecture. Implements RFC 6238 TOTP from cryptographic primitives.*
