import { Controller, Get, UseGuards } from '@nestjs/common';
import { JwtGuard } from './jwt.guard';

@Controller('admin/users')
@UseGuards(JwtGuard)
export class AdminUsersController {
  @Get()
  list() {
    return [];
  }
}
