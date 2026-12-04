import { Body, Controller, Post } from '@nestjs/common';
import { User } from './user.model';

@Controller('accounts')
export class UsersController {
  @Post()
  async createUser(@Body() body: any) {
    return User.create(body);
  }
}
