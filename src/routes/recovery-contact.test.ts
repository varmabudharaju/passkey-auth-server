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
  await app.inject({
    method: 'PUT',
    url: '/auth/recovery-contact',
    headers: { authorization: `Bearer ${accessToken}` },
    payload: { encryptedRecoveryContact: 'dGVzdA', recoveryContactNonce: 'bm9uY2U' },
  })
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
