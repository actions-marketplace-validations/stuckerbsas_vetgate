import { db } from '../db';
import { likeTerm } from '../lib/like';
export class OrderRepo {
  async search(q: string) {
    return db.query('SELECT * FROM orders WHERE note LIKE $1', [likeTerm(q)]);
  }
}
