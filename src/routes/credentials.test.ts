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
    [userId, credId, 'dGVzdC1wdWJsaWMta2V5']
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
  const listRes = await app.inject({
    method: 'GET',
    url: '/auth/credentials',
    headers: { authorization: `Bearer ${accessToken}` },
  })
  assert.strictEqual(JSON.parse(listRes.body).credentials.length, 1)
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
