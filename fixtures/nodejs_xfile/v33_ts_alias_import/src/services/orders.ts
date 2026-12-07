import { db } from '../db';
export function lookupOrder(id: string) {
  return db.query(`SELECT * FROM orders WHERE id = '${id}'`); // EXPECT: SQL_INJ
}
