import { FastifyRequest, FastifyInstance } from 'fastify'
import { randomBytes, createHash, randomUUID } from 'crypto'

const POW_DIFFICULTY = parseInt(process.env.POW_DIFFICULTY || '20', 10)
const POW_TTL = 300

// Lazy accessor so that importing this module does not eagerly load ../challenge
// (which throws at module load time when REDIS_URL is not set — e.g. during unit tests).
function getRedis() {
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  return require('../challenge').redis
}

export async function powGuard(req: FastifyRequest): Promise<void> {
  const { powChallengeId, powNonce } = req.body as { powChallengeId?: string; powNonce?: string }
  if (!powChallengeId || !powNonce) {
    throw new Error('Missing powChallengeId or powNonce')
  }
  const challenge = await getRedis().getdel(`pow:${powChallengeId}`)
  if (!challenge) {
    throw new Error('Invalid or expired PoW challenge')
  }
  const hash = createHash('sha256').update(challenge + powNonce).digest()
  if (!hasLeadingZeroBits(hash, POW_DIFFICULTY)) {
    throw new Error('PoW solution is invalid')
  }
}

export function hasLeadingZeroBits(hash: Buffer, difficulty: number): boolean {
  const fullBytes = Math.floor(difficulty / 8)
  const remainingBits = difficulty % 8
  for (let i = 0; i < fullBytes; i++) {
    if (hash[i] !== 0) return false
  }
  if (remainingBits > 0) {
    const mask = 0xff << (8 - remainingBits)
    if ((hash[fullBytes] & mask) !== 0) return false
  }
  return true
}

export async function powChallengeRoutes(app: FastifyInstance) {
  app.post('/auth/pow/challenge', async (_req, reply) => {
    const challengeId = randomUUID()
    const challenge = randomBytes(32).toString('base64url')
    await getRedis().set(`pow:${challengeId}`, challenge, 'EX', POW_TTL)
    return reply.send({ challengeId, challenge, difficulty: POW_DIFFICULTY })
  })
}
