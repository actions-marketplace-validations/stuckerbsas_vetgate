import { pool } from './pool';
export async function searchItems(q: string) {
  return pool.query(`SELECT * FROM items WHERE name LIKE '%${q}%'`); // EXPECT: SQL_INJ
}
