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
