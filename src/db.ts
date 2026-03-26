import { Pool, QueryResultRow } from 'pg'

if (!process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL environment variable is not set')
}

export const db = new Pool({
  connectionString: process.env.DATABASE_URL,
  max: 10,
  idleTimeoutMillis: 30000,
  connectionTimeoutMillis: 5000,
})

db.on('error', (err) => {
  console.error('Unexpected pg pool error', err)
})

export const query = <T extends QueryResultRow = any>(text: string, params?: (string | number | boolean | null | Date | Buffer)[]) =>
  db.query<T>(text, params)
