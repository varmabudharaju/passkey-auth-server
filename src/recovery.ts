import { randomBytes, createHash, timingSafeEqual } from 'crypto'

const CODE_COUNT = 8
const CODE_BYTES = 16 // 128 bits

export function generateRecoveryCodes(): string[] {
  const codes: string[] = []
  for (let i = 0; i < CODE_COUNT; i++) {
    const buf = randomBytes(CODE_BYTES)
    const hex = buf.toString('hex') // 32 hex chars = 128 bits
    // Format as xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx-xxxx (all 128 bits)
    const parts: string[] = []
    for (let j = 0; j < 32; j += 4) {
      parts.push(hex.slice(j, j + 4))
    }
    codes.push(parts.join('-'))
  }
  return codes
}

export function hashCode(code: string): string {
  return createHash('sha256').update(code).digest('hex')
}

export function verifyCode(code: string, storedHash: string): boolean {
  const candidateHash = createHash('sha256').update(code).digest('hex')
  const a = Buffer.from(candidateHash, 'hex')
  const b = Buffer.from(storedHash, 'hex')
  if (a.length !== b.length) return false
  return timingSafeEqual(a, b)
}

// Dummy hash for constant-time comparison when no real hash exists
export const DUMMY_HASH = createHash('sha256').update('dummy-nonexistent-code').digest('hex')
