import { FastifyInstance } from 'fastify'
import { createHash } from 'crypto'
import { requireAuth } from '../middleware/require-auth'
import { db, query } from '../db'

export async function credentialRoutes(app: FastifyInstance) {
  app.addHook('preHandler', requireAuth)

  app.get('/auth/credentials', async (req, reply) => {
    const userId = (req as any).userId as string
    const { rows } = await query<{
      id: string
      credential_id: string
      public_key: string
      created_at: string
    }>(
      'SELECT id, credential_id, public_key, created_at FROM credentials WHERE user_id = $1 ORDER BY created_at',
      [userId]
    )
    const credentials = rows.map((row) => ({
      id: row.id,
      credentialId: row.credential_id,
      fingerprint: createHash('sha256').update(row.public_key).digest('hex').slice(0, 8),
      createdAt: row.created_at,
    }))
    return reply.send({ credentials })
  })

  app.delete<{ Params: { id: string } }>('/auth/credentials/:id', async (req, reply) => {
    const userId = (req as any).userId as string
    const { id } = req.params

    // Use a serializable transaction to prevent race condition where two
    // concurrent deletes both pass the count check and leave zero credentials.
    const client = await db.connect()
    try {
      await client.query('BEGIN ISOLATION LEVEL SERIALIZABLE')
      const { rows: countRows } = await client.query<{ count: string }>(
        'SELECT COUNT(*) as count FROM credentials WHERE user_id = $1',
        [userId]
      )
      if (parseInt(countRows[0].count, 10) <= 1) {
        await client.query('ROLLBACK')
        return reply.status(400).send({ error: 'Cannot revoke last credential' })
      }
      const { rowCount } = await client.query(
        'DELETE FROM credentials WHERE id = $1 AND user_id = $2',
        [id, userId]
      )
      if (rowCount === 0) {
        await client.query('ROLLBACK')
        return reply.status(404).send({ error: 'Credential not found' })
      }
      await client.query('COMMIT')
      return reply.send({ success: true })
    } catch (err) {
      await client.query('ROLLBACK')
      throw err
    } finally {
      client.release()
    }
  })
}
