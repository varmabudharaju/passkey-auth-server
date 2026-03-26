import assert from 'node:assert'
import { test } from 'node:test'
import Fastify from 'fastify'
import { authRoutes } from './auth'

test('POST /auth/register/start returns challenge and rpId', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  const res = await app.inject({
    method: 'POST',
    url: '/auth/register/start',
  })

  assert.strictEqual(res.statusCode, 200)
  const body = JSON.parse(res.body)
  // challenge should be a base64url string
  assert.match(body.challenge, /^[A-Za-z0-9_-]+$/)
  assert.ok(body.challenge.length > 0)
  // rpId should be present
  assert.ok(body.rpId)
  // sessionId should be a valid UUID
  assert.match(body.sessionId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/)
})

test('POST /auth/register/finish returns 400 when sessionId or response is missing', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  // Missing both sessionId and response
  const resMissing = await app.inject({
    method: 'POST',
    url: '/auth/register/finish',
    payload: {},
  })
  assert.strictEqual(resMissing.statusCode, 400)
  const bodyMissing = JSON.parse(resMissing.body)
  assert.strictEqual(bodyMissing.error, 'Missing sessionId or response')

  // Missing response only
  const resMissingResponse = await app.inject({
    method: 'POST',
    url: '/auth/register/finish',
    payload: { sessionId: 'test-session' },
  })
  assert.strictEqual(resMissingResponse.statusCode, 400)
  const bodyMissingResponse = JSON.parse(resMissingResponse.body)
  assert.strictEqual(bodyMissingResponse.error, 'Missing sessionId or response')

  // Missing sessionId only
  const resMissingSession = await app.inject({
    method: 'POST',
    url: '/auth/register/finish',
    payload: { response: { id: 'cred-id' } },
  })
  assert.strictEqual(resMissingSession.statusCode, 400)
  const bodyMissingSession = JSON.parse(resMissingSession.body)
  assert.strictEqual(bodyMissingSession.error, 'Missing sessionId or response')
})

test('POST /auth/login/start accepts empty body for discoverable credentials', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  const res = await app.inject({
    method: 'POST',
    url: '/auth/login/start',
    payload: {},
  })
  assert.strictEqual(res.statusCode, 200)
  const body = JSON.parse(res.body)
  assert.ok(body.challenge)
  assert.ok(body.sessionId)
})

test('POST /auth/login/finish returns 400 when sessionId or response is missing', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  // Missing both
  const resMissing = await app.inject({
    method: 'POST',
    url: '/auth/login/finish',
    payload: {},
  })
  assert.strictEqual(resMissing.statusCode, 400)
  assert.strictEqual(JSON.parse(resMissing.body).error, 'Missing sessionId or response')

  // Missing response
  const resMissingResponse = await app.inject({
    method: 'POST',
    url: '/auth/login/finish',
    payload: { sessionId: 'test-session' },
  })
  assert.strictEqual(resMissingResponse.statusCode, 400)
  assert.strictEqual(JSON.parse(resMissingResponse.body).error, 'Missing sessionId or response')

  // Missing sessionId
  const resMissingSession = await app.inject({
    method: 'POST',
    url: '/auth/login/finish',
    payload: { response: { id: 'cred-id' } },
  })
  assert.strictEqual(resMissingSession.statusCode, 400)
  assert.strictEqual(JSON.parse(resMissingSession.body).error, 'Missing sessionId or response')
})

test('POST /auth/refresh returns 400 when refreshToken is missing', async () => {
  const app = Fastify()
  await app.register(authRoutes)

  const res = await app.inject({
    method: 'POST',
    url: '/auth/refresh',
    payload: {},
  })

  assert.strictEqual(res.statusCode, 400)
  const body = JSON.parse(res.body)
  assert.ok(body.error)
})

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
