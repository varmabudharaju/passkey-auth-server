import { FastifyInstance } from 'fastify'
import { requireAuth } from '../middleware/require-auth'
import { query } from '../db'

export async function recoveryContactRoutes(app: FastifyInstance) {
  app.addHook('preHandler', requireAuth)

  app.put('/auth/recovery-contact', async (req, reply) => {
    const userId = (req as any).userId as string
    const { encryptedRecoveryContact, recoveryContactNonce } = req.body as {
      encryptedRecoveryContact?: string | null
      recoveryContactNonce?: string | null
    }

    if (encryptedRecoveryContact === null || encryptedRecoveryContact === undefined) {
      await query(
        'UPDATE users SET encrypted_recovery_contact = NULL, recovery_contact_nonce = NULL WHERE id = $1',
        [userId]
      )
    } else {
      if (!recoveryContactNonce) {
        return reply.status(400).send({ error: 'Missing recoveryContactNonce' })
      }
      await query(
        'UPDATE users SET encrypted_recovery_contact = $1, recovery_contact_nonce = $2 WHERE id = $3',
        [Buffer.from(encryptedRecoveryContact, 'base64url'), Buffer.from(recoveryContactNonce, 'base64url'), userId]
      )
    }

    return reply.send({ success: true })
  })
}
