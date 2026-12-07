import { sql } from './db';
export async function getOrder(id: string) {
  return sql.query(`SELECT * FROM orders WHERE id = '${id}'`); // EXPECT: SQL_INJ
}
