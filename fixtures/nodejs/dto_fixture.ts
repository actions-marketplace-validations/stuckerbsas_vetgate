// FIXTURE-RULES: CMD_INJ
// FIXTURE-MIN-SEVERITY: medium
import { exec } from 'child_process';
import { Controller, Post, Body } from '@nestjs/common';
import { IsIn, IsInt, IsUUID, Matches, IsString, MaxLength } from 'class-validator';

// ---- class-validator DTOs: constrained fields are clean, free-text fields are not
class SearchDto {
  @IsIn(['asc', 'desc']) dir!: string;
  @IsInt() page!: number;
  @IsUUID() id!: string;
  @Matches(/^[a-z0-9_]+$/) slug!: string;
  @IsString() free!: string;
  @IsString() @MaxLength(20) short!: string;
}
@Controller('dto')
export class DtoController {
  @Post('a') a(@Body() dto: SearchDto) { exec('ls ' + dto.dir); }
  @Post('b') b(@Body() dto: SearchDto) { exec('ls ' + dto.id); }
  @Post('c') c(@Body() dto: SearchDto) { exec('ls ' + dto.slug); }
  @Post('d') d(@Body() dto: SearchDto) { exec('ls ' + dto.free); } // EXPECT: CMD_INJ
  @Post('e') e(@Body() dto: SearchDto) { exec('ls ' + dto.short); } // EXPECT: CMD_INJ
}
