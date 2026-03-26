# Passkey Auth Server

Zero-PII WebAuthn passkey authentication backend. No email, no password, no personal data stored.

Users authenticate via device biometrics (FaceID/TouchID). The server stores only a random UUID and a public key — nothing else.

## Requirements

- Node.js 20+
- PostgreSQL 14+ (with pgcrypto extension)
- Redis 6.2+ (GETDEL command required)

## Setup

1. Copy env file and fill in values:
   `cp .env.example .env`

2. Apply the database schema:
   `psql $DATABASE_URL -f migrations/001_init.sql`

3. Install dependencies:
   `npm install`

4. Start the server:
   `npm run dev`

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| DATABASE_URL | Yes | PostgreSQL connection string |
| REDIS_URL | Yes | Redis connection string |
| JWT_SECRET | Yes | 64+ char random string for signing JWTs |
| RP_ID | Yes (prod) | WebAuthn Relying Party ID (your domain, e.g. example.com) |
| RP_NAME | Yes (prod) | Human-readable app name |
| ORIGIN | Yes (prod) | Full origin URL (e.g. https://example.com) |
| PORT | No | Server port (default: 3000) |
| NODE_ENV | No | Set to 'production' to enforce env var checks |
| REGISTRATION_GUARDS | No | Comma-separated registration guards (pow, captcha) |
| POW_DIFFICULTY | No | Proof-of-work difficulty level (default: 20) |
| CAPTCHA_PROVIDER | No | CAPTCHA provider name |
| CAPTCHA_SECRET_KEY | No | CAPTCHA secret key |
| CAPTCHA_SITE_KEY | No | CAPTCHA site key |

## API Endpoints

| Method | Path | Description |
|---|---|---|
| GET | /health | Health check |
| POST | /auth/register/start | Step 1: Get registration challenge |
| POST | /auth/register/finish | Step 2: Verify passkey + create user |
| POST | /auth/login/start | Step 1: Get login challenge |
| POST | /auth/login/finish | Step 2: Verify signature + get tokens |
| POST | /auth/refresh | Rotate refresh token |
| POST | /auth/recover/start | Step 1: Start account recovery with backup code |
| POST | /auth/recover/finish | Step 2: Register new passkey on existing account |
| POST | /auth/recovery-codes/regenerate | Rotate all backup codes (requires auth) |
| PUT | /auth/recovery-contact | Set/update/remove encrypted recovery contact (requires auth) |
| POST | /auth/pow/challenge | Get proof-of-work puzzle |
| GET | /auth/credentials | List user's credentials (requires auth) |
| DELETE | /auth/credentials/:id | Revoke a credential (requires auth) |

## Security Design

- Private keys never leave the device Secure Enclave
- Server stores only public keys (useless without the device)
- Challenges are one-time use, expire in 5 minutes (Redis TTL)
- Access tokens expire in 15 minutes
- Refresh tokens rotate on every use (old token immediately invalidated)
- Auth endpoints rate-limited to 10 requests/minute per IP
- Authenticator counter tracked to detect cloned devices
- Backup recovery codes (8 one-time codes, SHA-256 hashed, constant-time verification)
- Refresh token family detection (replay triggers full family revocation)
- Pluggable registration guards (proof-of-work, CAPTCHA)
- Credential management (list, revoke with last-credential protection)

## Running Tests

```
npm test
```

Tests require PostgreSQL and Redis to be running with the schema applied.
