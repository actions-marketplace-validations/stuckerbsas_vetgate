import pino from 'pino';
const logger = pino({ redact: ['req.headers.authorization'] });

export async function exchange(code: string, userId: string) {
  logger.info({ userId }, 'oauth exchange completed');
  return { ok: true };
}
