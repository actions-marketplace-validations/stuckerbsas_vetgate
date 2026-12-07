import { Injectable } from '@nestjs/common';
import { DataSource } from 'typeorm';

@Injectable()
export class OrdersService {
  constructor(private readonly dataSource: DataSource) {}

  async byStatus(status: string) {
    return this.dataSource.query(`SELECT * FROM orders WHERE status = '${status}'`); // EXPECT: SQL_INJ
  }
}
