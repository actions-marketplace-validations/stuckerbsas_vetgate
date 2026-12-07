import { db } from '../db.js';
export const lookup = (id) => db.query(`SELECT * FROM orders WHERE id = ${id}`); // EXPECT: SQL_INJ
