import { createHash, createHmac } from 'node:crypto';

export function signUrl(url: string, secret: string): string {
  return createHmac('sha256', secret).update(url).digest('base64url');
}

export function fingerprint(buf: Buffer): string {
  return createHash('sha256').update(buf).digest('hex');
}
