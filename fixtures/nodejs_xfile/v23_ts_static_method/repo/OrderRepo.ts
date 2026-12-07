import { db } from '../db';
export class OrderRepo {
  static async search(q: string) {
    return db.query(`SELECT * FROM orders WHERE note LIKE '%${q}%'`); // EXPECT: SQL_INJ
  }
}
