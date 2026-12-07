import { pool } from './pool';
export async function getOrder(id: number) {
  return pool.query(`SELECT * FROM orders WHERE id = ${id}`);
}
