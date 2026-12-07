// FIXTURE-RULES: CMD_INJ
import { exec } from 'child_process';
import { ApolloServer } from '@apollo/server';
import { Hono } from 'hono';
import { Kafka } from 'kafkajs';
import { SQSEvent, SNSEvent, S3Event } from 'aws-lambda';
import { Resolver, Query, Args, Mutation } from '@nestjs/graphql';
import { Controller, Post, Req, UseInterceptors, NestInterceptor, ExecutionContext, CallHandler } from '@nestjs/common';
import express from 'express';

// GraphQL
export const resolvers = {
  Mutation: { runIt: (_p: unknown, args: { cmd: string }) => { exec(args.cmd); } }, // EXPECT: CMD_INJ
  Query: { ok: (_p: unknown, _args: unknown, ctx: any) => { exec(ctx.binary); } },
};
@Resolver()
export class R {
  @Mutation(() => String) run(@Args('cmd') cmd: string) { exec(cmd); return 'x'; } // EXPECT: CMD_INJ
}

// Deno / Bun / Hono
Deno.serve(async (req: Request) => { exec(new URL(req.url).searchParams.get('c')!); return new Response(); }); // EXPECT: CMD_INJ
Bun.serve({ async fetch(req: Request) { const b = await req.json(); exec(b.cmd); return new Response(); } }); // EXPECT: CMD_INJ
const app = new Hono();
app.post('/h', async (c) => { const b = await c.req.json(); exec(b.cmd); return c.text('x'); }); // EXPECT: CMD_INJ
app.get('/h2', (c) => { exec(c.req.query('cmd')!); return c.text('x'); }); // EXPECT: CMD_INJ
app.get('/h3', (c) => { exec(c.req.param('id')); return c.text('x'); }); // EXPECT: CMD_INJ

// Kafka batch, SNS / S3 events, interceptors
export async function run(kafka: Kafka) {
  await kafka.consumer({ groupId: 'g' }).run({ eachBatch: async ({ batch }) => { for (const m of batch.messages) { exec(m.value!.toString()); } } }); // EXPECT: CMD_INJ
}
export const snsHandler = async (event: SNSEvent) => { exec(event.Records[0].Sns.Message); }; // EXPECT: CMD_INJ
export const s3Handler = async (event: S3Event) => { exec(event.Records[0].s3.object.key); }; // EXPECT: CMD_INJ
export class LogInterceptor implements NestInterceptor {
  intercept(context: ExecutionContext, next: CallHandler) {
    const req = context.switchToHttp().getRequest();
    exec(req.query.cmd); // EXPECT: CMD_INJ
    return next.handle();
  }
}

// Webhooks (raw body parsed by the route)
const web = express();
web.post('/hook', express.raw({ type: '*/*' }), (req, res) => { const evt = JSON.parse(req.body.toString()); exec(evt.cmd); res.end(); }); // EXPECT: CMD_INJ

// Safe twins: values that are not attacker input
export const cfgHandler = async (event: SQSEvent) => { exec('uptime'); };
app.get('/safe', (c) => { exec('date'); return c.text(c.req.query('x') ?? ''); });
Deno.serve(async (req: Request) => { exec('uptime'); return new Response(new URL(req.url).pathname); });
