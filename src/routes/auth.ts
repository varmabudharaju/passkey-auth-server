import { FastifyInstance } from 'fastify'
import { generateRegistrationOptions, verifyRegistrationResponse, generateAuthenticationOptions, verifyAuthenticationResponse } from '@simplewebauthn/server'
import { createChallenge, consumeChallenge, redis } from '../challenge'
import { randomUUID } from 'crypto'
import { issueTokens, rotateRefreshToken } from '../tokens'
import { db, query } from '../db'
import { generateRecoveryCodes, hashCode, verifyCode, DUMMY_HASH } from '../recovery'
import { requireAuth } from '../middleware/require-auth'
import { loadGuards, runGuards } from '../guards'

const RP_ID = process.env.RP_ID || 'localhost'
const RP_NAME = process.env.RP_NAME || 'MyApp'

function getExpectedOrigin(): string {
  if (process.env.ORIGIN) return process.env.ORIGIN
  if (process.env.NODE_ENV === 'production') {
    throw new Error('ORIGIN environment variable is required in production')
  }
  return 'http://localhost'
}

const EXPECTED_ORIGIN = getExpectedOrigin()

const registrationGuards = loadGuards()

if (process.env.NODE_ENV === 'production' && (!process.env.RP_ID || !process.env.RP_NAME || !process.env.ORIGIN)) {
  throw new Error('RP_ID, RP_NAME, and ORIGIN environment variables are required in production')
}

export async function authRoutes(app: FastifyInstance) {
  app.post('/auth/register/start', async (req, reply) => {
    // Run registration guards (PoW, CAPTCHA, etc.)
    try {
      await runGuards(registrationGuards, req)
    } catch (err: any) {
      return reply.status(400).send({ error: err.message || 'Registration guard failed' })
    }

    const sessionId = randomUUID()

    let challenge: string
    try {
      // createChallenge returns a base64url-encoded 32-byte random string
      challenge = await createChallenge(sessionId)
    } catch (err) {
      app.log.error({ err }, 'Failed to create challenge')
      return reply.status(500).send({ error: 'Internal server error' })
    }

    const options = await generateRegistrationOptions({
      rpName: RP_NAME,
      rpID: RP_ID,
      userName: sessionId,
      // decode base64url back to raw bytes for WebAuthn
      challenge: Buffer.from(challenge, 'base64url'),
      authenticatorSelection: {
        authenticatorAttachment: 'platform',
        userVerification: 'required',
      },
    })

    return reply.send({ ...options, sessionId })
  })

  app.post('/auth/register/finish', async (req, reply) => {
    const { sessionId, response } = req.body as { sessionId: string; response: any }

    if (!sessionId || !response) {
      return reply.status(400).send({ error: 'Missing sessionId or response' })
    }

    let verification
    try {
      verification = await verifyRegistrationResponse({
        response,
        expectedChallenge: async (challenge: string) => {
          // challenge is the base64url value extracted from clientDataJSON by the library.
          // Our stored value is also base64url. consumeChallenge atomically gets-and-deletes
          // the stored challenge and returns true only if it matches.
          return consumeChallenge(sessionId, challenge)
        },
        expectedOrigin: EXPECTED_ORIGIN,
        expectedRPID: RP_ID,
        requireUserVerification: true,
      })
    } catch (err) {
      app.log.error({ err }, 'Registration verification failed')
      return reply.status(400).send({ error: 'Verification failed' })
    }

    if (!verification.verified || !verification.registrationInfo) {
      return reply.status(400).send({ error: 'Verification failed' })
    }

    const { credential } = verification.registrationInfo

    // credential.id is already a Base64URLString per v13 types.
    // credential.publicKey is Uint8Array — store as base64url string.
    const client = await db.connect()
    let userId: string
    let recoveryCodes: string[]
    try {
      await client.query('BEGIN')
      const userResult = await client.query<{ id: string }>(
        'INSERT INTO users DEFAULT VALUES RETURNING id'
      )
      userId = userResult.rows[0].id
      await client.query(
        'INSERT INTO credentials (user_id, credential_id, public_key, counter) VALUES ($1, $2, $3, $4)',
        [
          userId,
          credential.id,
          Buffer.from(credential.publicKey).toString('base64url'),
          credential.counter,
        ]
      )
      // Generate recovery codes within the same transaction
      recoveryCodes = generateRecoveryCodes()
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
  })

  app.post('/auth/login/start', async (req, reply) => {
    const { credentialId } = req.body as { credentialId?: string }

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

  app.post('/auth/login/finish', async (req, reply) => {
    const { sessionId, response } = req.body as { sessionId?: string; response?: any }

    if (!sessionId || !response) {
      return reply.status(400).send({ error: 'Missing sessionId or response' })
    }

    const credentialId = response.id as string
    if (!credentialId) {
      return reply.status(400).send({ error: 'Missing credential id in response' })
    }

    // Fetch stored credential
    let credResult
    try {
      credResult = await query<{ user_id: string; public_key: string; counter: number }>(
        'SELECT user_id, public_key, counter FROM credentials WHERE credential_id = $1',
        [credentialId]
      )
    } catch (err) {
      app.log.error({ err }, 'Database error during login/finish')
      return reply.status(500).send({ error: 'Internal server error' })
    }
    if (credResult.rows.length === 0) {
      return reply.status(400).send({ error: 'Invalid credential' })
    }

    const { user_id, public_key, counter } = credResult.rows[0]

    let verification
    try {
      verification = await verifyAuthenticationResponse({
        response,
        expectedChallenge: async (challenge: string) => consumeChallenge(sessionId, challenge),
        expectedOrigin: EXPECTED_ORIGIN,
        expectedRPID: RP_ID,
        credential: {
          id: credentialId,
          publicKey: Buffer.from(public_key, 'base64url'),
          counter,
        },
        requireUserVerification: true,
      })
    } catch (err) {
      app.log.error({ err }, 'Authentication verification failed')
      return reply.status(400).send({ error: 'Verification failed' })
    }

    if (!verification.verified) {
      return reply.status(400).send({ error: 'Verification failed' })
    }

    // Update counter to prevent cloned authenticator attacks
    try {
      await query(
        'UPDATE credentials SET counter = $1 WHERE credential_id = $2',
        [verification.authenticationInfo.newCounter, credentialId]
      )
    } catch (err) {
      app.log.error({ err }, 'Failed to update authenticator counter')
      return reply.status(500).send({ error: 'Internal server error' })
    }

    let tokens
    try {
      tokens = await issueTokens(user_id)
    } catch (err) {
      app.log.error({ err }, 'Failed to issue tokens after login')
      return reply.status(500).send({ error: 'Internal server error' })
    }

    return reply.send(tokens)
  })

  app.post('/auth/refresh', async (req, reply) => {
    const { refreshToken } = req.body as { refreshToken?: string }

    if (!refreshToken) {
      return reply.status(400).send({ error: 'Missing refreshToken' })
    }

    try {
      const tokens = await rotateRefreshToken(refreshToken)
      return reply.send(tokens)
    } catch (err) {
      // Don't leak whether token was not found vs expired vs other error
      app.log.warn({ err }, 'Refresh token rotation failed')
      return reply.status(401).send({ error: 'Invalid refresh token' })
    }
  })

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
    const EXPECTED_CODE_COUNT = 8
    let matchedId: string | null = null

    const comparisons: { id: string | null; hash: string }[] = codeRows.length > 0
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
      await redis.multi().incr(attemptsKey).expire(attemptsKey, 900).exec()
      return reply.status(400).send({ error: 'Invalid recovery request' })
    }

    // Mark code as used
    await query('UPDATE recovery_codes SET used_at = NOW() WHERE id = $1', [matchedId])

    // Create recovery session + challenge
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
        expectedOrigin: EXPECTED_ORIGIN,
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

    try {
      await query(
        'INSERT INTO credentials (user_id, credential_id, public_key, counter) VALUES ($1, $2, $3, $4)',
        [userId, credential.id, Buffer.from(credential.publicKey).toString('base64url'), credential.counter]
      )
    } catch (err) {
      app.log.error({ err }, 'Failed to insert recovery credential')
      return reply.status(500).send({ error: 'Internal server error' })
    }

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
      await client.query('DELETE FROM recovery_codes WHERE user_id = $1', [userId])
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
}
