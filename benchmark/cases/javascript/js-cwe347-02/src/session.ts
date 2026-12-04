import jwt from 'jsonwebtoken';

export function readSession(token: string) {
  const claims = jwt.verify(token, process.env.JWT_SECRET as string, { ignoreExpiration: true });
  return claims;
}
