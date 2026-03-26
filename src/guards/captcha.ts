import { FastifyRequest } from 'fastify'

const CAPTCHA_PROVIDER = process.env.CAPTCHA_PROVIDER
const CAPTCHA_SECRET_KEY = process.env.CAPTCHA_SECRET_KEY

interface TurnstileResponse {
  success: boolean
  'error-codes'?: string[]
}

export async function captchaGuard(req: FastifyRequest): Promise<void> {
  if (!CAPTCHA_PROVIDER || !CAPTCHA_SECRET_KEY) return
  const { captchaToken } = req.body as { captchaToken?: string }
  if (!captchaToken) {
    throw new Error('Missing captchaToken')
  }
  if (CAPTCHA_PROVIDER === 'turnstile') {
    const res = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({
        secret: CAPTCHA_SECRET_KEY,
        response: captchaToken,
      }),
    })
    const data = (await res.json()) as TurnstileResponse
    if (!data.success) {
      throw new Error('CAPTCHA verification failed')
    }
  } else {
    throw new Error(`Unknown CAPTCHA provider: ${CAPTCHA_PROVIDER}`)
  }
}
