import { Controller, Get, Query } from '@nestjs/common';
import { IOrderRepo } from './order.repo.interface';

@Controller('orders')
export class OrdersController {
  constructor(private readonly repo: IOrderRepo) {}

  @Get()
  list(@Query('status') status: string) {
    return this.repo.byStatus(status);
  }
}
