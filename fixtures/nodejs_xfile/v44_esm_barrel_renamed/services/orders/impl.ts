import { db } from '../../db';
export const findOrder = (id: string) => db.query(`SELECT * FROM orders WHERE id = '${id}'`); // EXPECT: SQL_INJ
