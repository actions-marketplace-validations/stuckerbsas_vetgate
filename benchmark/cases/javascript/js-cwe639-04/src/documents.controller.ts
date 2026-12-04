import { Controller, Get, Param, UseGuards } from '@nestjs/common';
import { JwtAuthGuard } from './jwt.guard';
import { DocumentsService } from './documents.service';

@Controller('documents')
@UseGuards(JwtAuthGuard)
export class DocumentsController {
  constructor(private readonly docs: DocumentsService) {}

  @Get(':id')
  findOne(@Param('id') id: string) {
    return this.docs.repo.findOneBy({ id });
  }
}
