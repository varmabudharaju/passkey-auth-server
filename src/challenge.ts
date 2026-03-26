import Redis from 'ioredis'
import { randomBytes } from 'crypto'

if (!process.env.REDIS_URL) {
  throw new Error('REDIS_URL environment variable is not set')
}

export const redis = new Redis(process.env.REDIS_URL)

redis.on('error', (err) => {
  console.error('Redis connection error', err)
})

// Challenge is keyed by session ID, expires in 5 minutes
export async function createChallenge(sessionId: string): Promise<string> {
  const challenge = randomBytes(32).toString('base64url')
  await redis.set(`challenge:${sessionId}`, challenge, 'EX', 300)
  return challenge
}

// Returns true only if challenge matches AND deletes it (one-time use)
export async function consumeChallenge(
  sessionId: string,
  challenge: string
): Promise<boolean> {
  const stored = await redis.getdel(`challenge:${sessionId}`)
  return stored === challenge
}
