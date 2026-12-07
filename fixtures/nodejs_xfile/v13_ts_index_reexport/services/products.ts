import { db } from '../db';
export async function searchProducts(q: string) {
  return db.query(`SELECT * FROM products WHERE title LIKE '%${q}%'`); // EXPECT: SQL_INJ
}
