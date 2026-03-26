import assert from 'node:assert'
import { test } from 'node:test'
import { createChallenge, consumeChallenge } from './challenge'

test('createChallenge returns a base64url string', async () => {
  const challenge = await createChallenge('test-session-1')
  assert.match(challenge, /^[A-Za-z0-9_-]+$/)
  assert.strictEqual(challenge.length, 43)
})

test('consumeChallenge returns true on first use', async () => {
  const challenge = await createChallenge('test-session-2')
  const valid = await consumeChallenge('test-session-2', challenge)
  assert.strictEqual(valid, true)
})

test('consumeChallenge returns false on replay', async () => {
  const challenge = await createChallenge('test-session-3')
  await consumeChallenge('test-session-3', challenge)
  const replay = await consumeChallenge('test-session-3', challenge)
  assert.strictEqual(replay, false)
})
