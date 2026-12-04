import pino from 'pino';
const logger = pino();

export async function exchange(code: string, token: string) {
  logger.info(`oauth exchange token=${token} code=${code}`);
  return { ok: true };
}
