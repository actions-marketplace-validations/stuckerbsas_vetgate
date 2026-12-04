import { createHash } from 'node:crypto';

export function signUrl(url: string, secret: string): string {
  return createHash('sha1').update(url + secret).digest('base64url');
}
