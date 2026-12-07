// FIXTURE-RULES: CMD_INJ, SQL_INJ
// Round-2 TypeScript variants: typed DTO classes, decorators, parameter properties, generics, casts, enums.
import { Controller, Get, Post, Body, Query, Param, Req } from '@nestjs/common';
import { exec } from 'child_process';
import { Pool } from 'pg';

enum Mode { Fast = 'fast', Slow = 'slow' }
interface RunDto { cmd: string; mode: Mode; }
class CreateDto { name!: string; }

class Runner {
  constructor(private readonly pool: Pool, private cfg: { shell: string }) {}
  run(c: string) { exec(c); } // EXPECT: CMD_INJ
  find(name: string) { return this.pool.query(`SELECT * FROM t WHERE name = '${name}'`); } // EXPECT: SQL_INJ
  safeFind(name: string) { return this.pool.query('SELECT * FROM t WHERE name = $1', [name]); }
}

@Controller('jobs')
export class JobsController {
  constructor(private readonly runner: Runner) {}

  @Post()
  create(@Body() dto: RunDto) {
    this.runner.run(dto.cmd);
  }

  @Get('q')
  query(@Query('name') name: string) {
    return this.runner.find(name);
  }

  @Get('q2/:id')
  byParam(@Param('id') id: string) {
    return this.runner.find(id as string);
  }

  @Get('q3')
  nonNull(@Query() q: Record<string, string>) {
    return this.runner.find(q.name!);
  }

  @Get('safe')
  safe(@Query('name') name: string) {
    return this.runner.safeFind(name);
  }

  @Post('enum')
  enumOnly(@Body() dto: RunDto) {
    const known: Record<Mode, string> = { [Mode.Fast]: 'uptime', [Mode.Slow]: 'date' };
    exec(known[dto.mode]);
  }

  @Post('generic')
  generic<T extends RunDto>(@Body() dto: T) {
    exec((dto as RunDto).cmd); // EXPECT: CMD_INJ
  }

  @Post('req')
  viaReq(@Req() req: { body: RunDto }) {
    const { cmd } = req.body;
    exec(cmd); // EXPECT: CMD_INJ
  }
}

export class Svc<T> {
  private last?: string;
  set(v: string) { this.last = v; }
  go() { exec(this.last!); } // EXPECT: CMD_INJ
}
export function use(s: Svc<string>, req: { query: { c: string } }) { s.set(req.query.c); s.go(); }
