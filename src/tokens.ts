import { SignJWT, jwtVerify } from 'jose'
import { randomBytes, createHash } from 'crypto'
import { query, db } from './db'

if (!process.env.JWT_SECRET) {
  throw new Error('JWT_SECRET environment variable is not set')
}

const JWT_SECRET = new TextEncoder().encode(process.env.JWT_SECRET)
const ACCESS_TOKEN_TTL = '15m'
const REFRESH_TOKEN_TTL_DAYS = 30

export async function issueTokens(userId: string) {
  // Short-lived JWT access token
  const accessToken = await new SignJWT({ sub: userId })
    .setProtectedHeader({ alg: 'HS256' })
    .setExpirationTime(ACCESS_TOKEN_TTL)
    .setIssuedAt()
    .sign(JWT_SECRET)

  // Refresh token: random bytes stored as SHA256 hash (never store raw)
  const rawRefresh = randomBytes(48).toString('base64url')
  const tokenHash = createHash('sha256').update(rawRefresh).digest('hex')
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_TTL_DAYS * 86400 * 1000)

  await query(
    'INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES ($1, $2, $3)',
    [userId, tokenHash, expiresAt]
  )

  return { accessToken, refreshToken: rawRefresh }
}

export async function verifyAccessToken(token: string) {
  const { payload } = await jwtVerify(token, JWT_SECRET)
  if (typeof payload.sub !== 'string') {
    throw new Error('Invalid token: missing sub claim')
  }
  return payload as { sub: string }
}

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
