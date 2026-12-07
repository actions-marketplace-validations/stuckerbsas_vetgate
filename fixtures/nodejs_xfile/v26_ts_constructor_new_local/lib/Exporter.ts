import { db } from '../db';
export class Exporter {
  async dump(table: string) {
    return db.query('SELECT * FROM ' + table); // EXPECT: SQL_INJ
  }
}
