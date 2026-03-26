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
