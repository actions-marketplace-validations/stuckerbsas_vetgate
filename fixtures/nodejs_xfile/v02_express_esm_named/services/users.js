import { pool } from '../db.js';
export async function searchUsers(name) {
  const sql = "SELECT id, email FROM users WHERE name LIKE '%" + name + "%'";
  const { rows } = await pool.query(sql); // EXPECT: SQL_INJ
  return rows;
}
