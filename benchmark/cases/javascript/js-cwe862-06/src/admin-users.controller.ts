import { Controller, Get, UseGuards } from '@nestjs/common';
import { JwtGuard } from './jwt.guard';
import { RolesGuard } from './roles.guard';
import { Roles } from './roles.decorator';

@Controller('admin/users')
@UseGuards(JwtGuard, RolesGuard)
@Roles('admin')
export class AdminUsersController {
  @Get()
  list() {
    return [];
  }
}
