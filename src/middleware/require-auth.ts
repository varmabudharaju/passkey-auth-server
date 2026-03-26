import { FastifyRequest, FastifyReply } from 'fastify'
import { verifyAccessToken } from '../tokens'

export async function requireAuth(req: FastifyRequest, reply: FastifyReply): Promise<void> {
  const authHeader = req.headers.authorization
  if (!authHeader || !authHeader.startsWith('Bearer ')) {
    return reply.status(401).send({ error: 'Missing or invalid Authorization header' })
  }

  const token = authHeader.slice(7)
  try {
    const payload = await verifyAccessToken(token)
    ;(req as any).userId = payload.sub
  } catch {
    return reply.status(401).send({ error: 'Invalid or expired token' })
  }
}
