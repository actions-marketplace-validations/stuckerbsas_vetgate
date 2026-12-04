import { User } from '../models/user';

export function verifyToken(token: string) { return true; }

export function currentUser(token: string): User | null {
  return verifyToken(token) ? ({ id: 'anon' } as User) : null;
}
