import assert from 'node:assert'
import { test } from 'node:test'
import { hasLeadingZeroBits } from './pow'

test('hasLeadingZeroBits returns true for hash with sufficient leading zeros', () => {
  const buf = Buffer.alloc(32, 0)
  buf[2] = 0xff
  assert.strictEqual(hasLeadingZeroBits(buf, 16), true)
  assert.strictEqual(hasLeadingZeroBits(buf, 17), false)
})

test('hasLeadingZeroBits returns false for hash without enough zeros', () => {
  const buf = Buffer.alloc(32, 0)
  buf[0] = 0x01
  assert.strictEqual(hasLeadingZeroBits(buf, 8), false)
  assert.strictEqual(hasLeadingZeroBits(buf, 7), true)
})

test('hasLeadingZeroBits handles partial byte correctly', () => {
  const buf = Buffer.alloc(32, 0)
  buf[1] = 0x04
  assert.strictEqual(hasLeadingZeroBits(buf, 13), true)
  assert.strictEqual(hasLeadingZeroBits(buf, 14), false)
})
