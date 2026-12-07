import { db } from '../db';
export class OrderService {
  lookup(id: number) {
    return db.query(`SELECT * FROM orders WHERE id = ${id}`);
  }
}
