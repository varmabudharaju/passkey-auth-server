# Auth Server Hardening Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Harden the zero-PII passkey auth server with account recovery, abuse prevention, credential management, and refresh token theft detection.

**Architecture:** Six independent features layered onto the existing Fastify/PostgreSQL/Redis stack. Each task produces a working, testable increment. The migration runs first, then features build in dependency order: recovery module (standalone) → auth middleware (needed by credential management and recovery-contact) → token family detection (modifies existing tokens.ts) → guards (pluggable, wired last) → implementation fixes (small patches).

**Tech Stack:** TypeScript, Fastify 5, PostgreSQL (pgcrypto), Redis (ioredis), SimpleWebAuthn v13, jose (JWT), Node.js native test runner.

**Spec:** `docs/superpowers/specs/2026-03-25-auth-hardening-design.md`

**Test runner:** `npm test` (runs `tsc` then `node --test dist/**/*.test.js`)

---

### Task 1: Database Migration

**Files:**
- Create: `migrations/002_recovery_and_families.sql`

- [ ] **Step 1: Write the migration file**

```sql
-- migrations/002_recovery_and_families.sql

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

- [ ] **Step 2: Apply migration**

Run: `psql $DATABASE_URL -f migrations/002_recovery_and_families.sql`
Expected: Tables created, columns added, no errors.

- [ ] **Step 3: Verify schema**

Run: `psql $DATABASE_URL -c "\dt" -c "\d recovery_codes" -c "\d refresh_tokens" -c "\d used_refresh_tokens"`
Expected: All tables/columns exist. `recovery_codes.code_hash` has UNIQUE constraint. `refresh_tokens.family_id` is NOT NULL with UUID default.

- [ ] **Step 4: Commit**

```bash
git add migrations/002_recovery_and_families.sql
git commit -m "feat: add migration for recovery codes, user contact columns, token families"
```

---

### Task 2: Recovery Code Module

**Files:**
- Create: `src/recovery.ts`
- Create: `src/recovery.test.ts`

This module handles generating, hashing, and verifying backup codes. It is standalone — no route logic, no Fastify dependency.

- [ ] **Step 1: Write the failing tests**

```typescript
// src/recovery.test.ts
import assert from 'node:assert'
import { test } from 'node:test'
import { generateRecoveryCodes, hashCode, verifyCode } from './recovery'

test('generateRecoveryCodes returns 8 codes in xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx format (128-bit)', () => {
  const codes = generateRecoveryCodes()
  assert.strictEqual(codes.length, 8)
  for (const code of codes) {
    // 32 hex chars = 128 bits, split into 8 groups of 4
    assert.match(code, /^[a-f0-9]{4}(-[a-f0-9]{4}){7}$/)
  }
})

test('generateRecoveryCodes produces unique codes each call', () => {
  const a = generateRecoveryCodes()
  const b = generateRecoveryCodes()
  // No overlap between two batches (statistically certain with 128-bit random)
  const setA = new Set(a)
  for (const code of b) {
    assert.ok(!setA.has(code))
  }
})

test('hashCode returns a hex SHA-256 hash', () => {
  const hash = hashCode('abcd-ef01-2345-6789')
  assert.match(hash, /^[a-f0-9]{64}$/)
})

test('hashCode is deterministic', () => {
  const a = hashCode('abcd-ef01-2345-6789')
  const b = hashCode('abcd-ef01-2345-6789')
  assert.strictEqual(a, b)
})

test('verifyCode returns true for matching code using constant-time compare', () => {
  const code = 'abcd-ef01-2345-6789'
  const hash = hashCode(code)
  assert.strictEqual(verifyCode(code, hash), true)
})

test('verifyCode returns false for wrong code', () => {
  const hash = hashCode('abcd-ef01-2345-6789')
  assert.strictEqual(verifyCode('0000-0000-0000-0000', hash), false)
})
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test`
Expected: FAIL — `./recovery` module not found.

- [ ] **Step 3: Write the implementation**

```typescript
// src/recovery.ts
import { randomBytes, createHash, timingSafeEqual } from 'crypto'

const CODE_COUNT = 8
const CODE_BYTES = 16 // 128 bits

export function generateRecoveryCodes(): string[] {
  const codes: string[] = []
  for (let i = 0; i < CODE_COUNT; i++) {
    const buf = randomBytes(CODE_BYTES)
    const hex = buf.toString('hex') // 32 hex chars = 128 bits
    // Format as xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx (all 128 bits)
    const parts: string[] = []
    for (let j = 0; j < 32; j += 4) {
      parts.push(hex.slice(j, j + 4))
    }
    codes.push(parts.join('-'))
  }
  return codes
}

export function hashCode(code: string): string {
  return createHash('sha256').update(code).digest('hex')
}

export function verifyCode(code: string, storedHash: string): boolean {
  const candidateHash = createHash('sha256').update(code).digest('hex')
  const a = Buffer.from(candidateHash, 'hex')
  const b = Buffer.from(storedHash, 'hex')
  if (a.length !== b.length) return false
  return timingSafeEqual(a, b)
}

// Dummy hash for constant-time comparison when no real hash exists
// (prevents timing side-channel on userId enumeration)
export const DUMMY_HASH = createHash('sha256').update('dummy-nonexistent-code').digest('hex')
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npm test`
Expected: All 6 new recovery tests PASS. All 11 existing tests still PASS.

- [ ] **Step 5: Commit**

```bash
git add src/recovery.ts src/recovery.test.ts
git commit -m "feat: add recovery code generation and verification module"
```

---

### Task 3: Auth Middleware (requireAuth)

**Files:**
- Create: `src/middleware/require-auth.ts`
- Create: `src/middleware/require-auth.test.ts`

Needed by credential management, recovery-contact, and recovery-codes/regenerate endpoints.

- [ ] **Step 1: Write the failing tests**

```typescript
// src/middleware/require-auth.test.ts
import assert from 'node:assert'
import { test } from 'node:test'
import Fastify from 'fastify'
import { requireAuth } from './require-auth'
import { issueTokens } from '../tokens'

test('requireAuth rejects request with no Authorization header', async () => {
  const app = Fastify()
  app.addHook('preHandler', requireAuth)
  app.get('/test', async (req) => ({ userId: (req as any).userId }))

  const res = await app.inject({ method: 'GET', url: '/test' })
  assert.strictEqual(res.statusCode, 401)
  assert.strictEqual(JSON.parse(res.body).error, 'Missing or invalid Authorization header')
})

test('requireAuth rejects request with invalid token', async () => {
  const app = Fastify()
  app.addHook('preHandler', requireAuth)
  app.get('/test', async (req) => ({ userId: (req as any).userId }))

  const res = await app.inject({
    method: 'GET',
    url: '/test',
    headers: { authorization: 'Bearer invalid-token' },
  })
  assert.strictEqual(res.statusCode, 401)
})

test('requireAuth attaches userId for valid token', async () => {
  const app = Fastify()
  app.addHook('preHandler', requireAuth)
  app.get('/test', async (req) => ({ userId: (req as any).userId }))

  const { accessToken } = await issueTokens('user-123')
  const res = await app.inject({
    method: 'GET',
    url: '/test',
    headers: { authorization: `Bearer ${accessToken}` },
  })
  assert.strictEqual(res.statusCode, 200)
  assert.strictEqual(JSON.parse(res.body).userId, 'user-123')
})
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test`
Expected: FAIL — `./require-auth` module not found.

- [ ] **Step 3: Write the implementation**

```typescript
// src/middleware/require-auth.ts
import { FastifyRequest, FastifyReply } from 'fastify'
import { verifyAccessToken } from '../tokens'

export async function requireAuth(req: FastifyRequest, reply: FastifyReply): Promise<void> {
  const authHeader = req.headers.authorization
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return reply.status(401).send({ error: 'Missing or invalid Authorization header' })
  }

  const token = authHeader.slice(7)
  try {
    const payload = await verifyAccessToken(token)
    ;(req as any).userId = payload.sub
  } catch {
    return reply.status(401).send({ error: 'Invalid or expired token' })
  }
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npm test`
Expected: All 3 new tests PASS. All existing tests still PASS.

- [ ] **Step 5: Commit**

```bash
git add src/middleware/require-auth.ts src/middleware/require-auth.test.ts
git commit -m "feat: add requireAuth JWT middleware"
```

---

### Task 4: Refresh Token Family Detection

**Files:**
- Modify: `src/tokens.ts`
- Modify: `src/tokens.test.ts`

Updates `rotateRefreshToken` to track families and detect replay attacks. `issueTokens` needs no code changes — the `family_id DEFAULT gen_random_uuid()` in the schema handles initial issuance.

- [ ] **Step 1: Write the new failing test for replay detection**

Add to `src/tokens.test.ts`:

```typescript
test('rotateRefreshToken detects replay and wipes token family', async () => {
  // Issue tokens for a user — creates family A
  const { refreshToken: original } = await issueTokens('user-replay')

  // Normal rotation — original is consumed, new token issued (same family)
  const rotated = await rotateRefreshToken(original)
  assert.ok(rotated.refreshToken)

  // Attempt to replay the original (already consumed) — should detect replay
  // and wipe all tokens in the family, including the rotated one
  await assert.rejects(() => rotateRefreshToken(original))

  // The rotated token should also be invalidated (family wiped)
  await assert.rejects(() => rotateRefreshToken(rotated.refreshToken))
})
```

- [ ] **Step 2: Run tests to verify the new test fails**

Run: `npm test`
Expected: The replay detection test FAILS — current `rotateRefreshToken` doesn't track used tokens or families.

- [ ] **Step 3: Update rotateRefreshToken implementation**

Replace the `rotateRefreshToken` function in `src/tokens.ts`:

```typescript
export async function rotateRefreshToken(rawToken: string) {
  const tokenHash = createHash('sha256').update(rawToken).digest('hex')
  const client = await db.connect()
  try {
    // Serializable isolation to prevent race conditions on replay detection
    await client.query('BEGIN ISOLATION LEVEL SERIALIZABLE')

    // Step 1: Try to find and consume the active token
    const { rows } = await client.query<{ user_id: string; family_id: string }>(
      `DELETE FROM refresh_tokens WHERE token_hash = $1 AND expires_at > NOW() RETURNING user_id, family_id`,
      [tokenHash]
    )

    if (rows.length > 0) {
      // Normal rotation: token was valid
      const { user_id: userId, family_id: familyId } = rows[0]

      // Move consumed token hash to used_refresh_tokens for replay detection
      await client.query(
        'INSERT INTO used_refresh_tokens (token_hash, family_id) VALUES ($1, $2)',
        [tokenHash, familyId]
      )

      // Issue new refresh token in the same family
      const rawRefresh = randomBytes(48).toString('base64url')
      const newTokenHash = createHash('sha256').update(rawRefresh).digest('hex')
      const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 86400 * 1000)
      await client.query(
        'INSERT INTO refresh_tokens (user_id, token_hash, expires_at, family_id) VALUES ($1, $2, $3, $4)',
        [userId, newTokenHash, expiresAt, familyId]
      )

      // Lazy prune: remove old used_refresh_tokens entries
      await client.query(
        `DELETE FROM used_refresh_tokens WHERE used_at < NOW() - INTERVAL '30 days'`
      )

      await client.query('COMMIT')

      // Issue access token (JWT signing is in-memory, outside transaction)
      const accessToken = await new SignJWT({ sub: userId })
        .setProtectedHeader({ alg: 'HS256' })
        .setExpirationTime(ACCESS_TOKEN_TTL)
        .setIssuedAt()
        .sign(JWT_SECRET)

      return { accessToken, refreshToken: rawRefresh }
    }

    // Step 2: Token not found in active tokens — check if it was already used (replay)
    const { rows: usedRows } = await client.query<{ family_id: string }>(
      'SELECT family_id FROM used_refresh_tokens WHERE token_hash = $1',
      [tokenHash]
    )

    if (usedRows.length > 0) {
      // REPLAY DETECTED — wipe the entire token family
      const familyId = usedRows[0].family_id
      await client.query('DELETE FROM refresh_tokens WHERE family_id = $1', [familyId])
      await client.query('COMMIT')
      throw new Error('Refresh token replay detected — token family revoked')
    }

    // Step 3: Not found anywhere — invalid or expired
    await client.query('ROLLBACK')
    throw new Error('Invalid or expired refresh token')
  } catch (err) {
    // Only rollback if we haven't already committed/rolled back
    try { await client.query('ROLLBACK') } catch { /* already ended */ }
    throw err
  } finally {
    client.release()
  }
}
```

- [ ] **Step 4: Run tests to verify all pass**

Run: `npm test`
Expected: All token tests PASS including the new replay detection test. Existing `rotateRefreshToken` test still passes.

- [ ] **Step 5: Commit**

```bash
git add src/tokens.ts src/tokens.test.ts
git commit -m "feat: add refresh token family detection with replay protection"
```

---

### Task 5: Credential Management Routes

**Files:**
- Create: `src/routes/credentials.ts`
- Create: `src/routes/credentials.test.ts`

- [ ] **Step 1: Write the failing tests**

```typescript
// src/routes/credentials.test.ts
import assert from 'node:assert'
import { test } from 'node:test'
import Fastify from 'fastify'
import { credentialRoutes } from './credentials'
import { issueTokens } from '../tokens'
import { query } from '../db'

async function createTestUser(): Promise<string> {
  const { rows } = await query<{ id: string }>('INSERT INTO users DEFAULT VALUES RETURNING id')
  return rows[0].id
}

async function createTestCredential(userId: string, credId: string): Promise<string> {
  const { rows } = await query<{ id: string }>(
    'INSERT INTO credentials (user_id, credential_id, public_key, counter) VALUES ($1, $2, $3, 0) RETURNING id',
    [userId, credId, 'dGVzdC1wdWJsaWMta2V5'] // base64url of "test-public-key"
  )
  return rows[0].id
}

test('GET /auth/credentials returns 401 without auth', async () => {
  const app = Fastify()
  await app.register(credentialRoutes)

  const res = await app.inject({ method: 'GET', url: '/auth/credentials' })
  assert.strictEqual(res.statusCode, 401)
})

test('GET /auth/credentials lists credentials for authenticated user', async () => {
  const app = Fastify()
  await app.register(credentialRoutes)

  const userId = await createTestUser()
  await createTestCredential(userId, 'cred-list-1')
  await createTestCredential(userId, 'cred-list-2')
  const { accessToken } = await issueTokens(userId)

  const res = await app.inject({
    method: 'GET',
    url: '/auth/credentials',
    headers: { authorization: `Bearer ${accessToken}` },
  })

  assert.strictEqual(res.statusCode, 200)
  const body = JSON.parse(res.body)
  assert.strictEqual(body.credentials.length, 2)
  // Each credential should have id, credentialId, fingerprint, created_at
  for (const cred of body.credentials) {
    assert.ok(cred.id)
    assert.ok(cred.credentialId)
    assert.ok(cred.fingerprint)
    assert.strictEqual(cred.fingerprint.length, 8)
    assert.ok(cred.createdAt)
  }
})

test('DELETE /auth/credentials/:id revokes a credential', async () => {
  const app = Fastify()
  await app.register(credentialRoutes)

  const userId = await createTestUser()
  const rowId1 = await createTestCredential(userId, 'cred-del-1')
  await createTestCredential(userId, 'cred-del-2')
  const { accessToken } = await issueTokens(userId)

  const res = await app.inject({
    method: 'DELETE',
    url: `/auth/credentials/${rowId1}`,
    headers: { authorization: `Bearer ${accessToken}` },
  })
  assert.strictEqual(res.statusCode, 200)

  // Verify it's gone
  const listRes = await app.inject({
    method: 'GET',
    url: '/auth/credentials',
    headers: { authorization: `Bearer ${accessToken}` },
  })
  const body = JSON.parse(listRes.body)
  assert.strictEqual(body.credentials.length, 1)
})

test('DELETE /auth/credentials/:id rejects deleting last credential', async () => {
  const app = Fastify()
  await app.register(credentialRoutes)

  const userId = await createTestUser()
  const rowId = await createTestCredential(userId, 'cred-last-1')
  const { accessToken } = await issueTokens(userId)

  const res = await app.inject({
    method: 'DELETE',
    url: `/auth/credentials/${rowId}`,
    headers: { authorization: `Bearer ${accessToken}` },
  })
  assert.strictEqual(res.statusCode, 400)
  assert.strictEqual(JSON.parse(res.body).error, 'Cannot revoke last credential')
})
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test`
Expected: FAIL — `./credentials` module not found.

- [ ] **Step 3: Write the implementation**

```typescript
// src/routes/credentials.ts
import { FastifyInstance } from 'fastify'
import { createHash } from 'crypto'
import { requireAuth } from '../middleware/require-auth'
import { db, query } from '../db'

export async function credentialRoutes(app: FastifyInstance) {
  app.addHook('preHandler', requireAuth)

  app.get('/auth/credentials', async (req, reply) => {
    const userId = (req as any).userId as string

    const { rows } = await query<{
      id: string
      credential_id: string
      public_key: string
      created_at: string
    }>(
      'SELECT id, credential_id, public_key, created_at FROM credentials WHERE user_id = $1 ORDER BY created_at',
      [userId]
    )

    const credentials = rows.map((row) => ({
      id: row.id,
      credentialId: row.credential_id,
      fingerprint: createHash('sha256').update(row.public_key).digest('hex').slice(0, 8),
      createdAt: row.created_at,
    }))

    return reply.send({ credentials })
  })

  app.delete<{ Params: { id: string } }>('/auth/credentials/:id', async (req, reply) => {
    const userId = (req as any).userId as string
    const { id } = req.params

    // Use a serializable transaction to prevent race condition where two
    // concurrent deletes both pass the count check and leave zero credentials.
    const client = await db.connect()
    try {
      await client.query('BEGIN ISOLATION LEVEL SERIALIZABLE')

      const { rows: countRows } = await client.query<{ count: string }>(
        'SELECT COUNT(*) as count FROM credentials WHERE user_id = $1',
        [userId]
      )
      if (parseInt(countRows[0].count, 10) <= 1) {
        await client.query('ROLLBACK')
        return reply.status(400).send({ error: 'Cannot revoke last credential' })
      }

      const { rowCount } = await client.query(
        'DELETE FROM credentials WHERE id = $1 AND user_id = $2',
        [id, userId]
      )
      if (rowCount === 0) {
        await client.query('ROLLBACK')
        return reply.status(404).send({ error: 'Credential not found' })
      }

      await client.query('COMMIT')
      return reply.send({ success: true })
    } catch (err) {
      await client.query('ROLLBACK')
      throw err
    } finally {
      client.release()
    }
  })
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npm test`
Expected: All 4 credential tests PASS.

- [ ] **Step 5: Register routes in index.ts**

Add to `src/index.ts`:

```typescript
import { credentialRoutes } from './routes/credentials'
// ... in start():
await app.register(credentialRoutes)
```

- [ ] **Step 6: Commit**

```bash
git add src/routes/credentials.ts src/routes/credentials.test.ts src/index.ts
git commit -m "feat: add credential list and revoke endpoints"
```

---

### Task 6: Recovery Endpoints (recover/start, recover/finish, regenerate)

**Files:**
- Modify: `src/routes/auth.ts`
- Modify: `src/routes/auth.test.ts`

This is the largest task. It adds three new endpoints to the existing auth routes file and updates `/auth/register/finish` to return recovery codes.

- [ ] **Step 1: Write failing tests for /auth/recover/start input validation**

Add to `src/routes/auth.test.ts`:

```typescript
test('POST /auth/recover/start returns 400 when userId or recoveryCode is missing', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  const resMissing = await app.inject({
    method: 'POST',
    url: '/auth/recover/start',
    payload: {},
  })
  assert.strictEqual(resMissing.statusCode, 400)
  assert.strictEqual(JSON.parse(resMissing.body).error, 'Invalid recovery request')

  const resMissingCode = await app.inject({
    method: 'POST',
    url: '/auth/recover/start',
    payload: { userId: 'some-uuid' },
  })
  assert.strictEqual(resMissingCode.statusCode, 400)
  assert.strictEqual(JSON.parse(resMissingCode.body).error, 'Invalid recovery request')
})

test('POST /auth/recover/start returns 400 for nonexistent user (no enumeration leak)', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  const res = await app.inject({
    method: 'POST',
    url: '/auth/recover/start',
    payload: { userId: '00000000-0000-4000-8000-000000000000', recoveryCode: '0000-0000-0000-0000' },
  })
  assert.strictEqual(res.statusCode, 400)
  assert.strictEqual(JSON.parse(res.body).error, 'Invalid recovery request')
})

test('POST /auth/recover/finish returns 400 when sessionId or response is missing', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  const res = await app.inject({
    method: 'POST',
    url: '/auth/recover/finish',
    payload: {},
  })
  assert.strictEqual(res.statusCode, 400)
  assert.strictEqual(JSON.parse(res.body).error, 'Missing sessionId or response')
})

test('POST /auth/recovery-codes/regenerate returns 401 without auth', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  const res = await app.inject({
    method: 'POST',
    url: '/auth/recovery-codes/regenerate',
    payload: {},
  })
  assert.strictEqual(res.statusCode, 401)
})
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test`
Expected: FAIL — routes don't exist yet.

- [ ] **Step 3: Add recovery imports to auth.ts**

Add these imports at the top of `src/routes/auth.ts`:

```typescript
import { generateRecoveryCodes, hashCode, verifyCode, DUMMY_HASH } from '../recovery'
import { requireAuth } from '../middleware/require-auth'
import { redis } from '../challenge'
```

- [ ] **Step 4: Add /auth/recover/start endpoint**

Add inside the `authRoutes` function in `src/routes/auth.ts`:

```typescript
  app.post('/auth/recover/start', async (req, reply) => {
    const { userId, recoveryCode } = req.body as { userId?: string; recoveryCode?: string }

    if (!userId || !recoveryCode) {
      return reply.status(400).send({ error: 'Invalid recovery request' })
    }

    // Check per-user rate limit
    const attemptsKey = `recovery_attempts:${userId}`
    const attempts = await redis.get(attemptsKey)
    if (attempts && parseInt(attempts, 10) >= 5) {
      return reply.status(400).send({ error: 'Invalid recovery request' })
    }

    // Fetch unused recovery codes for this user
    let codeRows: { id: string; code_hash: string }[]
    try {
      const result = await query<{ id: string; code_hash: string }>(
        'SELECT id, code_hash FROM recovery_codes WHERE user_id = $1 AND used_at IS NULL',
        [userId]
      )
      codeRows = result.rows
    } catch {
      codeRows = []
    }

    // Always verify against a consistent number of hashes to prevent timing side-channel.
    // Compare against all rows (or 8 dummy hashes if no rows exist) so timing
    // doesn't reveal whether the userId exists or how many codes they have.
    const EXPECTED_CODE_COUNT = 8
    let matchedId: string | null = null

    const comparisons = codeRows.length > 0
      ? codeRows.map((row) => ({ id: row.id, hash: row.code_hash }))
      : Array.from({ length: EXPECTED_CODE_COUNT }, () => ({ id: null, hash: DUMMY_HASH }))

    // Pad to EXPECTED_CODE_COUNT if user has fewer unused codes
    while (comparisons.length < EXPECTED_CODE_COUNT) {
      comparisons.push({ id: null, hash: DUMMY_HASH })
    }

    // Always iterate all comparisons — don't break early
    for (const { id, hash } of comparisons) {
      if (verifyCode(recoveryCode, hash) && id) {
        matchedId = id
      }
    }

    if (!matchedId) {
      // Increment failed attempts counter
      await redis.multi().incr(attemptsKey).expire(attemptsKey, 900).exec()
      return reply.status(400).send({ error: 'Invalid recovery request' })
    }

    // Mark code as used
    await query('UPDATE recovery_codes SET used_at = NOW() WHERE id = $1', [matchedId])

    // Create recovery session + challenge (same pattern as register/start)
    const sessionId = randomUUID()
    const challenge = await createChallenge(sessionId)

    // Store recovery session binding: sessionId -> userId
    await redis.set(`recovery_session:${sessionId}`, userId, 'EX', 300)

    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: RP_ID,
      userName: sessionId,
      challenge: Buffer.from(challenge, 'base64url'),
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
      },
    })

    return reply.send({ ...options, sessionId })
  })
```

- [ ] **Step 5: Add /auth/recover/finish endpoint**

Add inside the `authRoutes` function in `src/routes/auth.ts`:

```typescript
  app.post('/auth/recover/finish', async (req, reply) => {
    const { sessionId, response } = req.body as { sessionId?: string; response?: any }

    if (!sessionId || !response) {
      return reply.status(400).send({ error: 'Missing sessionId or response' })
    }

    // Retrieve and consume recovery session
    const userId = await redis.getdel(`recovery_session:${sessionId}`)
    if (!userId) {
      return reply.status(400).send({ error: 'Invalid or expired recovery session' })
    }

    let verification
    try {
      verification = await verifyRegistrationResponse({
        response,
        expectedChallenge: async (challenge: string) => consumeChallenge(sessionId, challenge),
        expectedOrigin: process.env.ORIGIN || 'http://localhost',
        expectedRPID: RP_ID,
        requireUserVerification: true,
      })
    } catch (err) {
      app.log.error({ err }, 'Recovery registration verification failed')
      return reply.status(400).send({ error: 'Verification failed' })
    }

    if (!verification.verified || !verification.registrationInfo) {
      return reply.status(400).send({ error: 'Verification failed' })
    }

    const { credential } = verification.registrationInfo

    // Insert new credential for existing user
    try {
      await query(
        'INSERT INTO credentials (user_id, credential_id, public_key, counter) VALUES ($1, $2, $3, $4)',
        [userId, credential.id, Buffer.from(credential.publicKey).toString('base64url'), credential.counter]
      )
    } catch (err) {
      app.log.error({ err }, 'Failed to insert recovery credential')
      return reply.status(500).send({ error: 'Internal server error' })
    }

    // Issue tokens
    let tokens
    try {
      tokens = await issueTokens(userId)
    } catch (err) {
      app.log.error({ err }, 'Failed to issue tokens after recovery')
      return reply.status(500).send({ error: 'Internal server error' })
    }

    // Generate fresh recovery codes (since one was consumed)
    const newCodes = generateRecoveryCodes()
    const client = await db.connect()
    try {
      await client.query('BEGIN')
      // Delete all old codes for this user
      await client.query('DELETE FROM recovery_codes WHERE user_id = $1', [userId])
      // Insert new codes
      for (const code of newCodes) {
        await client.query(
          'INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)',
          [userId, hashCode(code)]
        )
      }
      await client.query('COMMIT')
    } catch (err) {
      await client.query('ROLLBACK')
      app.log.error({ err }, 'Failed to regenerate recovery codes after recovery')
      return reply.status(500).send({ error: 'Internal server error' })
    } finally {
      client.release()
    }

    return reply.send({ userId, ...tokens, recoveryCodes: newCodes })
  })
```

- [ ] **Step 6: Add /auth/recovery-codes/regenerate endpoint**

Add inside the `authRoutes` function in `src/routes/auth.ts`:

```typescript
  app.post('/auth/recovery-codes/regenerate', { preHandler: requireAuth }, async (req, reply) => {
    const userId = (req as any).userId as string
    const { encryptedRecoveryContact, recoveryContactNonce } = req.body as {
      encryptedRecoveryContact?: string | null
      recoveryContactNonce?: string | null
    }

    const newCodes = generateRecoveryCodes()
    const client = await db.connect()
    try {
      await client.query('BEGIN')
      await client.query('DELETE FROM recovery_codes WHERE user_id = $1', [userId])
      for (const code of newCodes) {
        await client.query(
          'INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)',
          [userId, hashCode(code)]
        )
      }
      // Handle encrypted recovery contact
      if (encryptedRecoveryContact !== undefined) {
        if (encryptedRecoveryContact === null) {
          await client.query(
            'UPDATE users SET encrypted_recovery_contact = NULL, recovery_contact_nonce = NULL WHERE id = $1',
            [userId]
          )
        } else {
          await client.query(
            'UPDATE users SET encrypted_recovery_contact = $1, recovery_contact_nonce = $2 WHERE id = $3',
            [Buffer.from(encryptedRecoveryContact, 'base64url'), Buffer.from(recoveryContactNonce!, 'base64url'), userId]
          )
        }
      } else {
        // No re-encrypted contact provided — NULL out the old one
        await client.query(
          'UPDATE users SET encrypted_recovery_contact = NULL, recovery_contact_nonce = NULL WHERE id = $1',
          [userId]
        )
      }
      await client.query('COMMIT')
    } catch (err) {
      await client.query('ROLLBACK')
      app.log.error({ err }, 'Failed to regenerate recovery codes')
      return reply.status(500).send({ error: 'Internal server error' })
    } finally {
      client.release()
    }

    return reply.send({ recoveryCodes: newCodes })
  })
```

- [ ] **Step 7: Update /auth/register/finish to return recovery codes**

In `src/routes/auth.ts`, modify the existing `/auth/register/finish` handler. After the credential INSERT and within the same transaction, add recovery code generation:

Replace the block from `await client.query('COMMIT')` through `return reply.send({ userId, ...tokens })` with:

```typescript
      // Generate recovery codes within the same transaction
      const recoveryCodes = generateRecoveryCodes()
      for (const code of recoveryCodes) {
        await client.query(
          'INSERT INTO recovery_codes (user_id, code_hash) VALUES ($1, $2)',
          [userId, hashCode(code)]
        )
      }
      await client.query('COMMIT')
    } catch (err) {
      await client.query('ROLLBACK')
      app.log.error({ err }, 'Failed to create user and credential')
      return reply.status(500).send({ error: 'Internal server error' })
    } finally {
      client.release()
    }

    let tokens
    try {
      tokens = await issueTokens(userId)
    } catch (err) {
      app.log.error({ err }, 'Failed to issue tokens after registration')
      return reply.status(500).send({ error: 'Internal server error' })
    }
    return reply.send({ userId, ...tokens, recoveryCodes })
```

- [ ] **Step 8: Run all tests**

Run: `npm test`
Expected: All new recovery tests PASS. All existing tests still PASS.

- [ ] **Step 9: Commit**

```bash
git add src/routes/auth.ts src/routes/auth.test.ts
git commit -m "feat: add recovery endpoints and recovery codes in registration"
```

---

### Task 7: Recovery Contact Endpoint

**Files:**
- Create: `src/routes/recovery-contact.ts`
- Create: `src/routes/recovery-contact.test.ts`

- [ ] **Step 1: Write the failing tests**

```typescript
// src/routes/recovery-contact.test.ts
import assert from 'node:assert'
import { test } from 'node:test'
import Fastify from 'fastify'
import { recoveryContactRoutes } from './recovery-contact'
import { issueTokens } from '../tokens'
import { query } from '../db'

async function createTestUser(): Promise<string> {
  const { rows } = await query<{ id: string }>('INSERT INTO users DEFAULT VALUES RETURNING id')
  return rows[0].id
}

test('PUT /auth/recovery-contact returns 401 without auth', async () => {
  const app = Fastify()
  await app.register(recoveryContactRoutes)

  const res = await app.inject({
    method: 'PUT',
    url: '/auth/recovery-contact',
    payload: { encryptedRecoveryContact: 'abc', recoveryContactNonce: 'def' },
  })
  assert.strictEqual(res.statusCode, 401)
})

test('PUT /auth/recovery-contact stores encrypted contact', async () => {
  const app = Fastify()
  await app.register(recoveryContactRoutes)

  const userId = await createTestUser()
  const { accessToken } = await issueTokens(userId)

  const res = await app.inject({
    method: 'PUT',
    url: '/auth/recovery-contact',
    headers: { authorization: `Bearer ${accessToken}` },
    payload: { encryptedRecoveryContact: 'dGVzdA', recoveryContactNonce: 'bm9uY2U' },
  })
  assert.strictEqual(res.statusCode, 200)
  assert.strictEqual(JSON.parse(res.body).success, true)

  // Verify stored in DB
  const { rows } = await query<{ encrypted_recovery_contact: Buffer; recovery_contact_nonce: Buffer }>(
    'SELECT encrypted_recovery_contact, recovery_contact_nonce FROM users WHERE id = $1',
    [userId]
  )
  assert.ok(rows[0].encrypted_recovery_contact)
  assert.ok(rows[0].recovery_contact_nonce)
})

test('PUT /auth/recovery-contact with null removes contact', async () => {
  const app = Fastify()
  await app.register(recoveryContactRoutes)

  const userId = await createTestUser()
  const { accessToken } = await issueTokens(userId)

  // Set first
  await app.inject({
    method: 'PUT',
    url: '/auth/recovery-contact',
    headers: { authorization: `Bearer ${accessToken}` },
    payload: { encryptedRecoveryContact: 'dGVzdA', recoveryContactNonce: 'bm9uY2U' },
  })

  // Remove
  const res = await app.inject({
    method: 'PUT',
    url: '/auth/recovery-contact',
    headers: { authorization: `Bearer ${accessToken}` },
    payload: { encryptedRecoveryContact: null },
  })
  assert.strictEqual(res.statusCode, 200)

  const { rows } = await query<{ encrypted_recovery_contact: Buffer | null }>(
    'SELECT encrypted_recovery_contact FROM users WHERE id = $1',
    [userId]
  )
  assert.strictEqual(rows[0].encrypted_recovery_contact, null)
})
```

- [ ] **Step 2: Run tests to verify they fail**

Run: `npm test`
Expected: FAIL — module not found.

- [ ] **Step 3: Write the implementation**

```typescript
// src/routes/recovery-contact.ts
import { FastifyInstance } from 'fastify'
import { requireAuth } from '../middleware/require-auth'
import { query } from '../db'

export async function recoveryContactRoutes(app: FastifyInstance) {
  app.addHook('preHandler', requireAuth)

  app.put('/auth/recovery-contact', async (req, reply) => {
    const userId = (req as any).userId as string
    const { encryptedRecoveryContact, recoveryContactNonce } = req.body as {
      encryptedRecoveryContact?: string | null
      recoveryContactNonce?: string | null
    }

    if (encryptedRecoveryContact === null || encryptedRecoveryContact === undefined) {
      await query(
        'UPDATE users SET encrypted_recovery_contact = NULL, recovery_contact_nonce = NULL WHERE id = $1',
        [userId]
      )
    } else {
      if (!recoveryContactNonce) {
        return reply.status(400).send({ error: 'Missing recoveryContactNonce' })
      }
      await query(
        'UPDATE users SET encrypted_recovery_contact = $1, recovery_contact_nonce = $2 WHERE id = $3',
        [Buffer.from(encryptedRecoveryContact, 'base64url'), Buffer.from(recoveryContactNonce, 'base64url'), userId]
      )
    }

    return reply.send({ success: true })
  })
}
```

- [ ] **Step 4: Run tests to verify they pass**

Run: `npm test`
Expected: All 3 tests PASS.

- [ ] **Step 5: Register routes in index.ts**

Add to `src/index.ts`:

```typescript
import { recoveryContactRoutes } from './routes/recovery-contact'
// ... in start():
await app.register(recoveryContactRoutes)
```

- [ ] **Step 6: Commit**

```bash
git add src/routes/recovery-contact.ts src/routes/recovery-contact.test.ts src/index.ts
git commit -m "feat: add encrypted recovery contact endpoint"
```

---

### Task 8: Registration Guards (PoW + CAPTCHA)

**Files:**
- Create: `src/guards/index.ts`
- Create: `src/guards/pow.ts`
- Create: `src/guards/captcha.ts`
- Create: `src/guards/pow.test.ts`
- Modify: `src/routes/auth.ts` (wire guards into register/start)
- Modify: `src/index.ts` (register PoW challenge endpoint)

- [ ] **Step 1: Write guard composition module**

```typescript
// src/guards/index.ts
import { FastifyRequest } from 'fastify'
import { powGuard } from './pow'
import { captchaGuard } from './captcha'

export type RegistrationGuard = (req: FastifyRequest) => Promise<void>

const guardRegistry: Record<string, RegistrationGuard> = {
  pow: powGuard,
  captcha: captchaGuard,
}

export function loadGuards(): RegistrationGuard[] {
  const guardNames = process.env.REGISTRATION_GUARDS
  if (!guardNames) return []

  return guardNames.split(',').map((name) => {
    const guard = guardRegistry[name.trim()]
    if (!guard) throw new Error(`Unknown registration guard: ${name.trim()}`)
    return guard
  })
}

export async function runGuards(guards: RegistrationGuard[], req: FastifyRequest): Promise<void> {
  for (const guard of guards) {
    await guard(req)
  }
}
```

- [ ] **Step 2: Write PoW guard and its challenge endpoint**

```typescript
// src/guards/pow.ts
import { FastifyRequest, FastifyInstance } from 'fastify'
import { randomBytes, createHash, randomUUID } from 'crypto'
import { redis } from '../challenge'

const POW_DIFFICULTY = parseInt(process.env.POW_DIFFICULTY || '20', 10)
const POW_TTL = 300 // 5 minutes

export async function powGuard(req: FastifyRequest): Promise<void> {
  const { powChallengeId, powNonce } = req.body as { powChallengeId?: string; powNonce?: string }

  if (!powChallengeId || !powNonce) {
    throw new Error('Missing powChallengeId or powNonce')
  }

  // GETDEL: retrieve and delete in one atomic operation (one-time use)
  const challenge = await redis.getdel(`pow:${powChallengeId}`)
  if (!challenge) {
    throw new Error('Invalid or expired PoW challenge')
  }

  // Verify: SHA-256(challenge + nonce) must have POW_DIFFICULTY leading zero bits
  const hash = createHash('sha256').update(challenge + powNonce).digest()
  if (!hasLeadingZeroBits(hash, POW_DIFFICULTY)) {
    throw new Error('PoW solution is invalid')
  }
}

export function hasLeadingZeroBits(hash: Buffer, difficulty: number): boolean {
  const fullBytes = Math.floor(difficulty / 8)
  const remainingBits = difficulty % 8

  for (let i = 0; i < fullBytes; i++) {
    if (hash[i] !== 0) return false
  }

  if (remainingBits > 0) {
    const mask = 0xff << (8 - remainingBits)
    if ((hash[fullBytes] & mask) !== 0) return false
  }

  return true
}

export async function powChallengeRoutes(app: FastifyInstance) {
  app.post('/auth/pow/challenge', async (_req, reply) => {
    const challengeId = randomUUID()
    const challenge = randomBytes(32).toString('base64url')

    await redis.set(`pow:${challengeId}`, challenge, 'EX', POW_TTL)

    return reply.send({
      challengeId,
      challenge,
      difficulty: POW_DIFFICULTY,
    })
  })
}
```

- [ ] **Step 3: Write CAPTCHA guard**

```typescript
// src/guards/captcha.ts
import { FastifyRequest } from 'fastify'

const CAPTCHA_PROVIDER = process.env.CAPTCHA_PROVIDER
const CAPTCHA_SECRET_KEY = process.env.CAPTCHA_SECRET_KEY

interface TurnstileResponse {
  success: boolean
  'error-codes'?: string[]
}

export async function captchaGuard(req: FastifyRequest): Promise<void> {
  if (!CAPTCHA_PROVIDER || !CAPTCHA_SECRET_KEY) return // Disabled when not configured

  const { captchaToken } = req.body as { captchaToken?: string }
  if (!captchaToken) {
    throw new Error('Missing captchaToken')
  }

  if (CAPTCHA_PROVIDER === 'turnstile') {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        secret: CAPTCHA_SECRET_KEY,
        response: captchaToken,
      }),
    })

    const data = (await res.json()) as TurnstileResponse
    if (!data.success) {
      throw new Error('CAPTCHA verification failed')
    }
  } else {
    throw new Error(`Unknown CAPTCHA provider: ${CAPTCHA_PROVIDER}`)
  }
}
```

- [ ] **Step 4: Write PoW tests**

```typescript
// src/guards/pow.test.ts
import assert from 'node:assert'
import { test } from 'node:test'
import { createHash, randomBytes } from 'crypto'
import { hasLeadingZeroBits } from './pow'

test('hasLeadingZeroBits returns true for hash with sufficient leading zeros', () => {
  // A hash starting with 0x00 0x00 has at least 16 leading zero bits
  const buf = Buffer.alloc(32, 0)
  buf[2] = 0xff
  assert.strictEqual(hasLeadingZeroBits(buf, 16), true)
  assert.strictEqual(hasLeadingZeroBits(buf, 17), true) // bit 17 is still 0
})

test('hasLeadingZeroBits returns false for hash without enough zeros', () => {
  const buf = Buffer.alloc(32, 0)
  buf[0] = 0x01 // only 7 leading zero bits
  assert.strictEqual(hasLeadingZeroBits(buf, 8), false)
  assert.strictEqual(hasLeadingZeroBits(buf, 7), true)
})

test('hasLeadingZeroBits handles partial byte correctly', () => {
  const buf = Buffer.alloc(32, 0)
  buf[1] = 0x04 // binary: 00000100 — 5 leading zeros in this byte
  // Total: 8 (first byte) + 5 = 13 leading zero bits
  assert.strictEqual(hasLeadingZeroBits(buf, 13), true)
  assert.strictEqual(hasLeadingZeroBits(buf, 14), false)
})
```

- [ ] **Step 5: Run tests to verify they pass**

Run: `npm test`
Expected: All 3 PoW tests PASS.

- [ ] **Step 6: Wire guards into /auth/register/start**

In `src/routes/auth.ts`, import and apply guards:

```typescript
import { loadGuards, runGuards } from '../guards'

// At module level (outside authRoutes function):
const registrationGuards = loadGuards()
```

In the `/auth/register/start` handler, add at the very beginning (before challenge creation):

```typescript
    // Run registration guards (PoW, CAPTCHA, etc.)
    try {
      await runGuards(registrationGuards, req)
    } catch (err: any) {
      return reply.status(400).send({ error: err.message || 'Registration guard failed' })
    }
```

- [ ] **Step 7: Register PoW challenge route in index.ts**

Add to `src/index.ts`:

```typescript
import { powChallengeRoutes } from './guards/pow'
// ... in start(), with a higher rate limit:
await app.register(async (instance) => {
  instance.register(rateLimit, { max: 30, timeWindow: '1 minute', global: false })
  instance.register(powChallengeRoutes)
})
```

Note: This wraps the PoW challenge route in its own scope with a higher rate limit (30/min) while the rest of the app keeps 10/min.

- [ ] **Step 8: Run all tests**

Run: `npm test`
Expected: All tests PASS.

- [ ] **Step 9: Commit**

```bash
git add src/guards/ src/routes/auth.ts src/index.ts
git commit -m "feat: add pluggable registration guards with PoW and CAPTCHA"
```

---

### Task 9: Implementation Fixes

**Files:**
- Modify: `src/routes/auth.ts`
- Modify: `src/routes/auth.test.ts`

Three small fixes: discoverable credentials, credential enumeration, origin validation.

- [ ] **Step 1: Write test for discoverable credentials (login without credentialId)**

Add to `src/routes/auth.test.ts`:

```typescript
test('POST /auth/login/start accepts empty body for discoverable credentials', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  const res = await app.inject({
    method: 'POST',
    url: '/auth/login/start',
    payload: {},
  })
  // Should return 200 with a challenge (not 400 for missing credentialId)
  assert.strictEqual(res.statusCode, 200)
  const body = JSON.parse(res.body)
  assert.ok(body.challenge)
  assert.ok(body.sessionId)
})
```

- [ ] **Step 2: Run test to verify it fails**

Run: `npm test`
Expected: FAIL — currently returns 400 for missing credentialId.

- [ ] **Step 3: Update /auth/login/start for discoverable credentials**

In `src/routes/auth.ts`, replace the `/auth/login/start` handler:

```typescript
  app.post('/auth/login/start', async (req, reply) => {
    const { credentialId } = req.body as { credentialId?: string }

    // If credentialId is provided, verify it exists (non-discoverable flow)
    let allowCredentials: { id: string }[] = []
    if (credentialId) {
      let credResult
      try {
        credResult = await query<{ user_id: string; counter: number }>(
          'SELECT user_id, counter FROM credentials WHERE credential_id = $1',
          [credentialId]
        )
      } catch (err) {
        app.log.error({ err }, 'Database error during login/start')
        return reply.status(500).send({ error: 'Internal server error' })
      }
      if (credResult.rows.length === 0) {
        return reply.status(400).send({ error: 'Invalid credentialId' })
      }
      allowCredentials = [{ id: credentialId }]
    }
    // If no credentialId: discoverable flow — empty allowCredentials

    const sessionId = randomUUID()

    let challenge: string
    try {
      challenge = await createChallenge(sessionId)
    } catch (err) {
      app.log.error({ err }, 'Failed to create login challenge')
      return reply.status(500).send({ error: 'Internal server error' })
    }

    let options
    try {
      options = await generateAuthenticationOptions({
        rpID: RP_ID,
        challenge: Buffer.from(challenge, 'base64url'),
        allowCredentials,
        userVerification: 'required',
      })
    } catch (err) {
      app.log.error({ err }, 'Failed to generate authentication options')
      return reply.status(500).send({ error: 'Internal server error' })
    }
    return reply.send({ ...options, sessionId })
  })
```

- [ ] **Step 4: Fix credential enumeration in /auth/login/finish**

In `src/routes/auth.ts`, find the `credResult.rows.length === 0` check in the `/auth/login/finish` handler and change:

```typescript
    // Before:
    // return reply.status(404).send({ error: 'Credential not found' })
    // After:
    return reply.status(400).send({ error: 'Invalid credential' })
```

- [ ] **Step 5: Remove the old login/start test that conflicts**

Delete this entire test from `src/routes/auth.test.ts` (it asserts 400 for missing credentialId, which is now valid in discoverable flow):

```typescript
// DELETE THIS TEST:
test('POST /auth/login/start returns 400 when credentialId is missing', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  const res = await app.inject({
    method: 'POST',
    url: '/auth/login/start',
    payload: {},
  })
  assert.strictEqual(res.statusCode, 400)
  const body = JSON.parse(res.body)
  assert.strictEqual(body.error, 'Missing credentialId')
})
```

The new discoverable credentials test (Step 1) replaces its coverage.

- [ ] **Step 6: Tighten origin validation**

In `src/routes/auth.ts`, add a helper at the top of the file (after the existing `RP_ID`/`RP_NAME` constants):

```typescript
function getExpectedOrigin(): string {
  if (process.env.ORIGIN) return process.env.ORIGIN
  if (process.env.NODE_ENV === 'production') {
    throw new Error('ORIGIN environment variable is required in production')
  }
  return 'http://localhost'
}

const EXPECTED_ORIGIN = getExpectedOrigin()
```

Then replace all occurrences of `process.env.ORIGIN || 'http://localhost'` with `EXPECTED_ORIGIN` in `verifyRegistrationResponse` and `verifyAuthenticationResponse` calls. This ensures the origin is validated once at startup and production always requires explicit configuration.

- [ ] **Step 7: Run all tests**

Run: `npm test`
Expected: All tests PASS.

- [ ] **Step 8: Commit**

```bash
git add src/routes/auth.ts src/routes/auth.test.ts
git commit -m "fix: support discoverable credentials, fix enumeration leak, tighten origin"
```

---

### Task 10: Update .env.example and README

**Files:**
- Modify: `.env.example`
- Modify: `README.md`

- [ ] **Step 1: Update .env.example with new variables**

Add to `.env.example`:

```env
# Registration guards (optional, comma-separated: pow, captcha)
REGISTRATION_GUARDS=
POW_DIFFICULTY=20
# CAPTCHA (optional)
CAPTCHA_PROVIDER=
CAPTCHA_SECRET_KEY=
CAPTCHA_SITE_KEY=
```

- [ ] **Step 2: Update README.md**

Update the API Endpoints table to include all new endpoints. Update the Environment Variables table. Update the Security Design section to mention recovery codes, token family detection, and registration guards.

- [ ] **Step 3: Commit**

```bash
git add .env.example README.md
git commit -m "docs: update env example and README for hardening features"
```

---

### Task 11: Full Integration Test Run

- [ ] **Step 1: Run the complete test suite**

Run: `npm test`
Expected: All tests PASS — old and new.

- [ ] **Step 2: Verify the server starts**

Run: `npm run dev`
Expected: Server starts on port 3000 with no errors. Ctrl+C to stop.

- [ ] **Step 3: Verify migration is clean on a fresh database**

Run: `psql $DATABASE_URL -f migrations/001_init.sql && psql $DATABASE_URL -f migrations/002_recovery_and_families.sql`
Expected: No errors.
