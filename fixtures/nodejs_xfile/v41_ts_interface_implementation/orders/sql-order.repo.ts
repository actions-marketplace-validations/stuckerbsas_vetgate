import { IOrderRepo } from './order.repo.interface';
import { db } from '../db';

export class SqlOrderRepo implements IOrderRepo {
  async byStatus(status: string) {
    return db.query(`SELECT * FROM orders WHERE status = '${status}'`); // EXPECT: SQL_INJ
  }
}
