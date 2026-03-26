# Auth Server Hardening Design

Addresses known faults in the zero-PII passkey auth system: account recovery, abuse prevention, credential management, token theft detection, and CSRF protection.

## Design Principles

- **Zero-PII by default.** Privacy is the baseline. Users may opt into reduced privacy for convenience (e.g., encrypted recovery contact), but the server never stores plaintext PII.
- **Pluggable over opinionated.** Abuse prevention is configurable per deployment. Sensible defaults, no lock-in.
- **Platform authenticators only.** `authenticatorAttachment: 'platform'` stays. Security over convenience.

---

## 1. Account Recovery

### 1.1 Backup Codes

On registration, the server generates 8 one-time recovery codes. Each code is 128-bit random, formatted as `xxxx-xxxx-xxxx-xxxx` for readability. Codes are returned to the client once. The server stores only SHA-256 hashes.

**Integration with registration:** `/auth/register/finish` must be updated to generate recovery codes as part of user creation (within the same transaction). The response changes from `{ userId, accessToken, refreshToken }` to `{ userId, accessToken, refreshToken, recoveryCodes }`. The client must display/store these codes — they are never shown again.

**Schema:**

```sql
CREATE TABLE recovery_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL UNIQUE,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX idx_recovery_codes_user_id ON recovery_codes(user_id);
```

**Recovery flow:**

1. `POST /auth/recover/start` — client sends `{ userId, recoveryCode }`
2. Server hashes the code using SHA-256, matches against unused recovery_codes rows for that user using constant-time comparison (`crypto.timingSafeEqual`) to prevent timing side-channels
3. **Enumeration prevention:** Whether the `userId` doesn't exist, has no recovery codes, or the code is wrong, the response is always the same: `400 { error: "Invalid recovery request" }`. The server must not leak whether a userId is registered. To ensure consistent timing, always perform the hash + compare even when the userId has no rows (compare against a dummy hash).
4. If valid, marks code as used (`used_at = NOW()`), generates a registration challenge scoped to the existing user. Returns a `sessionId` (stored in Redis like the normal register flow) that binds the challenge to this recovery session.
5. `POST /auth/recover/finish` — client sends `{ sessionId, response }`. Server consumes the challenge via the `sessionId`, verifies the passkey registration, and inserts the new credential against the existing user (does not create a new user). The `sessionId` must map to a valid recovery session — the server stores `recovery_session:{sessionId} -> userId` in Redis (TTL 5 minutes) alongside the challenge.
6. Returns new tokens and new recovery codes (since one was just consumed)

**Recovery rate limiting:** Recovery attempts are subject to the global 10 req/min/IP rate limit. Additionally, per-user attempt limiting applies: after 5 failed recovery attempts for a given `userId`, recovery is locked for that user for 15 minutes. The failed attempt counter is stored in Redis (`recovery_attempts:{userId}`, TTL 15 minutes, incremented on failure).

**Regeneration:** `POST /auth/recovery-codes/regenerate` (authenticated) — deletes all existing codes, issues 8 new ones. If an `encrypted_recovery_contact` exists, the client must re-encrypt it with a key derived from the new codes in the same request (pass `encryptedRecoveryContact` and `recoveryContactNonce` in the body). If these fields are omitted, the existing encrypted contact is NULLed out since the old decryption key is now destroyed. Allows users to rotate codes on suspected compromise.

**Rejected alternative:** Social/threshold recovery (K-of-N contacts approve). Too complex for a general-purpose service, only works for social apps, awkward UX.

### 1.2 Optional Encrypted Recovery Contact

Users may optionally store an encrypted recovery contact (email or phone). The client encrypts the contact info locally using a key derived from their backup codes (PBKDF2 of the first code). The server stores only ciphertext.

**Schema changes:**

```sql
ALTER TABLE users ADD COLUMN encrypted_recovery_contact BYTEA;
ALTER TABLE users ADD COLUMN recovery_contact_nonce BYTEA;
```

The server cannot read this data. It is a client-side convenience — a client app could implement flows where the user proves ownership of the contact through an external channel, then uses a backup code to decrypt.

**Endpoint:** `PUT /auth/recovery-contact` (authenticated) — accepts `{ encryptedRecoveryContact, recoveryContactNonce }` (both base64url-encoded). Stores the opaque blobs. To remove, send `{ encryptedRecoveryContact: null }`. This is the only way to initially set or update the encrypted contact.

**Tradeoff:** Two nullable columns for an opaque blob. The server gains no PII. The client gains a recovery affordance.

---

## 2. Abuse Prevention — Pluggable Registration Guards

### 2.1 Guard Interface

A `RegistrationGuard` is an async function that runs before `/auth/register/start` issues a challenge. If any guard throws, registration is blocked.

```typescript
type RegistrationGuard = (req: FastifyRequest) => Promise<void>
```

Guards are composed as an ordered array. All must pass. Configured via `REGISTRATION_GUARDS` env var (comma-separated names). No guards configured = no extra checks (backwards compatible).

### 2.2 Proof-of-Work Guard

**Prerequisite endpoint:** `POST /auth/pow/challenge` is a standalone endpoint, not part of the guard middleware chain. The client must call it before `/register/start`. The guard then validates the solution submitted with the registration request.

**Flow:**

1. Client calls `POST /auth/pow/challenge` — server generates a random challenge string, stores it in Redis (`pow:{challengeId}`, TTL 5 minutes), and returns `{ challengeId, challenge, difficulty }`.
2. Client finds a `nonce` (string) such that `SHA-256(challenge + nonce)` has `difficulty` leading zero bits.
3. Client calls `POST /auth/register/start` with `{ powChallengeId, powNonce }` in the request body (alongside any other guard fields like `captchaToken`).
4. The PoW guard extracts `powChallengeId` and `powNonce` from the request body, retrieves the challenge from Redis via `GETDEL` (one-time use), verifies `SHA-256(challenge + powNonce)` has the required leading zeros. If invalid, throws.

**Storage:** Redis only — PoW challenges are short-lived and disposable. Key pattern: `pow:{challengeId}` with value `challenge`, TTL 5 minutes. No Postgres table needed. Redis TTL handles cleanup automatically.

**Configuration:**

- `POW_DIFFICULTY` — number of leading zero bits required (default: 20, ~1 second on modern hardware)

**Rate limiting note:** `/auth/pow/challenge` should have a more generous rate limit (30 req/min/IP) than auth endpoints, since a legitimate user may need multiple puzzle attempts.

### 2.3 CAPTCHA Guard

Generic adapter that validates a token against a CAPTCHA provider. Ships with Cloudflare Turnstile implementation. The client solves the CAPTCHA widget and sends the token with the registration request.

**Configuration:**

- `CAPTCHA_PROVIDER` — provider name (currently `turnstile`)
- `CAPTCHA_SECRET_KEY` — server-side verification secret
- `CAPTCHA_SITE_KEY` — client-side widget key (returned in challenge response for client convenience)

Disabled when env vars are absent.

**Configuration example:**

```env
REGISTRATION_GUARDS=pow,captcha
POW_DIFFICULTY=20
CAPTCHA_PROVIDER=turnstile
CAPTCHA_SECRET_KEY=0x...
CAPTCHA_SITE_KEY=0x...
```

---

## 3. Credential Management

### 3.1 Auth Middleware

New `requireAuth` middleware extracts and verifies the JWT from the `Authorization: Bearer` header, attaches `userId` to the request.

```typescript
async function requireAuth(req: FastifyRequest, reply: FastifyReply): Promise<void>
```

### 3.2 Endpoints

| Method | Path | Auth | Description |
|---|---|---|---|
| GET | /auth/credentials | Required | List all credentials for the authenticated user |
| DELETE | /auth/credentials/:id | Required | Revoke a specific credential by row UUID |

**List response:** Returns `id` (row UUID), `credentialId` (WebAuthn credential ID), `created_at`, and a fingerprint (first 8 chars of SHA-256 of the public key) for device identification without leaking the full key.

**Revoke behavior:** Uses the row UUID (`id` primary key) as the route parameter — not the WebAuthn `credential_id` — since UUIDs are a more conventional REST identifier. Deletes the credential row. If it is the user's last credential, returns 400 — cannot leave an account with no login method.

---

## 4. Refresh Token Family Detection

### 4.1 Problem

Current rotation is simple delete-and-reissue. If an attacker uses a stolen refresh token before the legitimate user, the attacker gets valid tokens and the legit user is silently locked out.

### 4.2 Token Families

Add `family_id` to refresh tokens. A family represents a single login session's chain of refresh tokens. Every rotation inherits the same `family_id`.

**Schema changes:**

```sql
ALTER TABLE refresh_tokens ADD COLUMN family_id UUID NOT NULL DEFAULT gen_random_uuid();

CREATE TABLE used_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  family_id UUID NOT NULL,
  used_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
```

### 4.3 Detection Logic

On initial token issuance (login finish, register finish, recovery finish), `issueTokens` inserts a refresh token row. The `family_id` column has `DEFAULT gen_random_uuid()`, so each new login session automatically gets a fresh family. On rotation, `rotateRefreshToken` must explicitly propagate the existing `family_id` to the new token.

The entire detection logic executes within a single serializable transaction to prevent race conditions (e.g., two concurrent replay attempts both reading `used_refresh_tokens` before either completes the family wipe):

1. Hash the incoming token
2. Check `refresh_tokens` — if found and not expired: normal rotation. Delete old token, move hash to `used_refresh_tokens`, insert new token with same `family_id`
3. If NOT found in `refresh_tokens`, check `used_refresh_tokens` — if found: this is a replay (token was already consumed). **Delete ALL `refresh_tokens` with that `family_id`**. This forces the attacker's stolen session and any downstream tokens to become invalid.
4. If not found in either table: token is simply invalid (expired or fabricated)

**Pruning:** `used_refresh_tokens` entries older than 30 days are pruned (matches refresh token TTL). Done lazily — on each rotation, delete rows where `used_at < NOW() - INTERVAL '30 days'`.

**Tradeoff:** Extra table, extra write per rotation. Industry-standard approach per RFC 6749 Section 10.4.

---

## 5. CSRF Protection — Not Required

CSRF attacks rely on the browser automatically attaching credentials (cookies) to cross-origin requests. In the current architecture, refresh tokens are sent in the **request body**, not cookies. An attacker on a different origin cannot forge a refresh request because they don't have the token value.

Passkey endpoints are inherently phishing-resistant (challenge-response with origin binding).

**Therefore, no CSRF protection is needed.** If a future version moves refresh tokens into `HttpOnly` cookies, CSRF protection (double-submit cookie pattern) should be added at that time. This is documented as a design decision, not an oversight.

---

## 6. Implementation Fixes

### 6.1 Discoverable Credentials

Update `/auth/login/start` to support calls without a `credentialId`. When omitted, the server sends an empty `allowCredentials` list. The authenticator shows all registered passkeys for the relying party. This removes the client's burden of remembering its credential ID.

**Note:** In the discoverable flow, the server cannot associate the challenge with a specific user at start time. The user is only identified at finish time when the authenticator's response includes the credential ID. The challenge is keyed by `sessionId` only.

The existing `credentialId`-based flow remains supported for backwards compatibility.

### 6.2 Credential Enumeration Fix

`/auth/login/finish` currently returns 404 for unknown credentials (the `credResult.rows.length === 0` check). Change to 400 to match `/auth/login/start`'s behavior and prevent enumeration.

### 6.3 Origin Validation

Tighten `expectedOrigin` fallback. Currently `process.env.ORIGIN || 'http://localhost'` — ensure the production environment guard at the top of auth.ts (the `NODE_ENV === 'production'` check) also covers this fallback consistently. In development, allow `http://localhost` variants. In production, require exact match.

---

## New API Endpoints Summary

| Method | Path | Auth | Description |
|---|---|---|---|
| POST | /auth/recover/start | No | Start recovery with backup code |
| POST | /auth/recover/finish | No | Register new passkey on existing account |
| POST | /auth/recovery-codes/regenerate | Required | Rotate all backup codes |
| PUT | /auth/recovery-contact | Required | Set/update/remove encrypted recovery contact |
| POST | /auth/pow/challenge | No | Get proof-of-work puzzle |
| GET | /auth/credentials | Required | List user's credentials |
| DELETE | /auth/credentials/:id | Required | Revoke a credential by row UUID |

## New/Updated Environment Variables

| Variable | Required | Default | Description |
|---|---|---|---|
| REGISTRATION_GUARDS | No | (none) | Comma-separated guard list (e.g., `pow,captcha`) |
| POW_DIFFICULTY | No | 20 | Proof-of-work leading zero bits |
| CAPTCHA_PROVIDER | No | (none) | CAPTCHA provider (`turnstile`) |
| CAPTCHA_SECRET_KEY | No | (none) | Server-side CAPTCHA secret |
| CAPTCHA_SITE_KEY | No | (none) | Client-side CAPTCHA key |

## File Structure

```
src/
├── index.ts                    (updated: register guards)
├── db.ts                       (unchanged)
├── challenge.ts                (unchanged)
├── tokens.ts                   (updated: family_id, replay detection)
├── middleware/
│   └── require-auth.ts         (new: JWT auth middleware)
├── guards/
│   ├── index.ts                (new: guard composition and loading)
│   ├── pow.ts                  (new: proof-of-work guard, Redis-backed)
│   └── captcha.ts              (new: CAPTCHA adapter)
├── routes/
│   ├── auth.ts                 (updated: recovery endpoints, discoverable login, recovery codes in register)
│   ├── credentials.ts          (new: list/revoke endpoints)
│   └── recovery-contact.ts     (new: encrypted contact set/update/remove)
├── recovery.ts                 (new: backup code generation and verification)
└── tests/                      (expanded for all new features)

migrations/
├── 001_init.sql                (unchanged)
└── 002_recovery_and_families.sql  (new: recovery_codes, user columns, token families)
```

## Migration: 002_recovery_and_families.sql

```sql
-- Recovery codes
CREATE TABLE recovery_codes (
  id UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_id UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL UNIQUE,
  used_at TIMESTAMPTZ,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_recovery_codes_user_id ON recovery_codes(user_id);

-- Encrypted recovery contact (optional, client-side encrypted)
ALTER TABLE users ADD COLUMN encrypted_recovery_contact BYTEA;
ALTER TABLE users ADD COLUMN recovery_contact_nonce BYTEA;

-- Refresh token families
ALTER TABLE refresh_tokens ADD COLUMN family_id UUID NOT NULL DEFAULT gen_random_uuid();

CREATE TABLE used_refresh_tokens (
  token_hash TEXT PRIMARY KEY,
  family_id UUID NOT NULL,
  used_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX idx_used_refresh_tokens_family_id ON used_refresh_tokens(family_id);
```

**Note:** Proof-of-work challenges are stored in Redis only (no Postgres table). See Section 2.2.
