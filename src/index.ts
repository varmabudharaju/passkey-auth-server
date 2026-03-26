import Fastify from 'fastify'
import rateLimit from '@fastify/rate-limit'
import Redis from 'ioredis'
import { authRoutes } from './routes/auth'
import { recoveryContactRoutes } from './routes/recovery-contact'
import { credentialRoutes } from './routes/credentials'
import { powChallengeRoutes } from './guards/pow'

const app = Fastify({ logger: true })

app.get('/health', async () => ({ status: 'ok' }))

const start = async () => {
  const rateLimitRedis = new Redis(process.env.REDIS_URL!)
  rateLimitRedis.on('error', (err) => {
    console.error('Rate limit Redis error', err)
  })

  // Rate limiting: 10 requests per minute per IP on all routes
  // Uses Redis for distributed rate limiting across multiple server instances
  await app.register(rateLimit, {
    redis: rateLimitRedis,
    max: 10,
    timeWindow: '1 minute',
    keyGenerator: (req) => req.ip ?? 'unknown',
    errorResponseBuilder: (_req, context) => ({
      error: 'Too many requests',
      statusCode: 429,
      retryAfter: context.after,
    }),
  })

  // PoW challenge endpoint with higher rate limit (30/min vs 10/min global)
  await app.register(async (instance) => {
    instance.register(rateLimit, { max: 30, timeWindow: '1 minute', global: false })
    instance.register(powChallengeRoutes)
  })

  await app.register(authRoutes)
  await app.register(recoveryContactRoutes)
  await app.register(credentialRoutes)
  await app.listen({ port: parseInt(process.env.PORT ?? '3000', 10), host: '0.0.0.0' })
}

start().catch((err) => {
  app.log.error(err)
  process.exit(1)
})
