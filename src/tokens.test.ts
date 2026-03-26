import assert from 'node:assert'
import { test } from 'node:test'
import { issueTokens, verifyAccessToken, rotateRefreshToken } from './tokens'

test('issueTokens returns accessToken and refreshToken', async () => {
  const userId = 'test-user-id'
  const { accessToken, refreshToken } = await issueTokens(userId)
  assert.ok(accessToken)
  assert.ok(refreshToken)
  assert.ok(typeof accessToken === 'string')
  assert.ok(typeof refreshToken === 'string')
})

test('verifyAccessToken returns userId from valid token', async () => {
  const userId = 'test-user-id'
  const { accessToken } = await issueTokens(userId)
  const decoded = await verifyAccessToken(accessToken)
  assert.strictEqual(decoded.sub, userId)
})

test('rotateRefreshToken returns new tokens and invalidates old', async () => {
  const { refreshToken } = await issueTokens('user-1')
  const newTokens = await rotateRefreshToken(refreshToken)
  assert.ok(newTokens.accessToken)
  assert.ok(newTokens.refreshToken)
  assert.notStrictEqual(newTokens.refreshToken, refreshToken)
  // Old token should now be invalid
  await assert.rejects(() => rotateRefreshToken(refreshToken))
})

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
