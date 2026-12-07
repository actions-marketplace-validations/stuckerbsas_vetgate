import { Pool } from 'pg';
import { joinSql } from './clauses';
const pool = new Pool();
export async function listOrders(sortBy) {
  const statement = joinSql('SELECT id, total FROM orders', 'ORDER BY ' + sortBy, 'LIMIT 50');
  return pool.query(statement); // EXPECT: SQL_INJ
}
