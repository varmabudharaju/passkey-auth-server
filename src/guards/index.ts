import { FastifyRequest } from 'fastify'
import { powGuard } from './pow'
import { captchaGuard } from './captcha'

export type RegistrationGuard = (req: FastifyRequest) => Promise<void>

const guardRegistry: Record<string, RegistrationGuard> = {
  pow: powGuard,
  captcha: captchaGuard,
}

export function loadGuards(): RegistrationGuard[] {
  const guardNames = process.env.REGISTRATION_GUARDS
  if (!guardNames) return []
  return guardNames.split(',').map((name) => {
    const guard = guardRegistry[name.trim()]
    if (!guard) throw new Error(`Unknown registration guard: ${name.trim()}`)
    return guard
  })
}

export async function runGuards(guards: RegistrationGuard[], req: FastifyRequest): Promise<void> {
  for (const guard of guards) {
    await guard(req)
  }
}
