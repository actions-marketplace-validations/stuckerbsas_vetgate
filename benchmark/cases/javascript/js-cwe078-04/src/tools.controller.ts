import { Controller, Get, Query } from '@nestjs/common';
import { execSync } from 'child_process';

@Controller('tools')
export class ToolsController {
  @Get('whois')
  whois(@Query('domain') domain: string) {
    const raw = execSync('whois ' + domain).toString();
    return { raw };
  }
}
