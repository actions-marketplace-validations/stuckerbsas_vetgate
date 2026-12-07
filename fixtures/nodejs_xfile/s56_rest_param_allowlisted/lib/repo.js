import { Pool } from 'pg';
import { joinSql } from './clauses';
const pool = new Pool();
const SORTS = { newest: 'created_at DESC', oldest: 'created_at ASC' };
export async function listOrders(sortBy) {
  const statement = joinSql('SELECT id, total FROM orders', 'ORDER BY ' + (SORTS[sortBy] || SORTS.newest), 'LIMIT 50');
  return pool.query(statement);
}
