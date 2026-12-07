// FIXTURE-RULES: CMD_INJ
// Input channels other than the classic (req, res) pair: each one hands attacker data to exec().
import { exec } from 'child_process';
import { Controller, Post, Body, Query, Param, Headers, Injectable, CanActivate, ExecutionContext, UseGuards } from '@nestjs/common';
import { initTRPC } from '@trpc/server';
import { Worker } from 'bullmq';
import { Kafka } from 'kafkajs';
import amqp from 'amqplib';
import { Server } from 'socket.io';
import WebSocket, { WebSocketServer } from 'ws';
import { ipcMain } from 'electron';
import restify from 'restify';
import polka from 'polka';
import { createApp, eventHandler, readBody, getQuery, getRouterParam, defineEventHandler } from 'h3';
import { Elysia } from 'elysia';
import { Router } from '@oak/oak';

const t = initTRPC.create();
// ---- tRPC: `input` is request data, `ctx` is not
export const router = t.router({
  run: t.procedure.input((v: any) => v as { cmd: string }).mutation(({ input }) => { exec(input.cmd); }), // EXPECT: CMD_INJ
  runCtx: t.procedure.mutation(({ ctx }: any) => { exec(ctx.shellBinary); }),
  run2: t.procedure.input((v: any) => v).query(async (opts) => { exec(opts.input.cmd); }), // EXPECT: CMD_INJ
});

// ---- NestJS
class Dto { cmd!: string }
@Controller('x')
export class XController {
  @Post('a') a(@Body() body: Dto) { exec(body.cmd); } // EXPECT: CMD_INJ
  @Post('b') b(@Body('cmd') cmd: string) { exec(cmd); } // EXPECT: CMD_INJ
  @Post('c') c(@Query() q: any) { exec(q.cmd); } // EXPECT: CMD_INJ
  @Post('d/:id') d(@Param('id') id: string) { exec(id); } // EXPECT: CMD_INJ
  @Post('e') e(@Headers('x-cmd') h: string) { exec(h); } // EXPECT: CMD_INJ
  @Post('f') f(@Body() body: Dto) { exec('uptime'); }
}
@Injectable()
export class AuthGuard implements CanActivate {
  canActivate(context: ExecutionContext) {
    const request = context.switchToHttp().getRequest();
    exec(request.headers['x-run']); // EXPECT: CMD_INJ
    return true;
  }
}

// ---- queues and brokers
new Worker('q', async (job) => { exec(job.data.cmd); }); // EXPECT: CMD_INJ
const kafka = new Kafka({ brokers: [] });
export async function consume() {
  const consumer = kafka.consumer({ groupId: 'g' });
  await consumer.run({ eachMessage: async ({ message }) => { exec(message.value!.toString()); } }); // EXPECT: CMD_INJ
}
export async function amqpConsume() {
  const ch = await (await amqp.connect('amqp://x')).createChannel();
  await ch.consume('q', (msg) => { exec(msg!.content.toString()); }); // EXPECT: CMD_INJ
}
export const sqsHandler = async (event: { Records: { body: string }[] }) => {
  for (const r of event.Records) { exec(r.body); } // EXPECT: CMD_INJ
};

// ---- Lambda / edge runtimes
export const handler = async (event: any) => { exec(event.queryStringParameters.cmd); }; // EXPECT: CMD_INJ
export const apigwV2 = async (event: any) => { exec(JSON.parse(event.body).cmd); }; // unnamed, untyped `event`: indistinguishable from any callback
export default {
  async fetch(request: Request) {
    const body = await request.json();
    exec(body.cmd); // EXPECT: CMD_INJ
    const u = new URL(request.url);
    exec(u.searchParams.get('c')!); // EXPECT: CMD_INJ
    exec(request.headers.get('x-c')!); // EXPECT: CMD_INJ
    const fd = await request.formData();
    exec(fd.get('c') as string); // EXPECT: CMD_INJ
    return new Response('ok');
  },
};
export async function POST(request: Request) { const { cmd } = await request.json(); exec(cmd); return new Response(); } // EXPECT: CMD_INJ
export async function action(formData: FormData) { 'use server'; exec(formData.get('cmd') as string); } // EXPECT: CMD_INJ

// ---- sockets
const io = new Server();
io.on('connection', (socket) => {
  socket.on('run', (cmd: string) => { exec(cmd); }); // EXPECT: CMD_INJ
  socket.on('disconnect', () => { exec('date'); });
});
const wss = new WebSocketServer({ port: 1 });
wss.on('connection', (ws) => { ws.on('message', (data) => { exec(data.toString()); }); }); // EXPECT: CMD_INJ

// ---- Electron
ipcMain.handle('run', (_event, cmd: string) => { exec(cmd); }); // EXPECT: CMD_INJ

// ---- less common HTTP frameworks
const server = restify.createServer();
server.post('/r', (req, res, next) => { exec((req.body as any).cmd); next(); }); // EXPECT: CMD_INJ
polka().post('/p', (req: any, res) => { exec(req.body.cmd); }); // EXPECT: CMD_INJ
export const h3h = defineEventHandler(async (event) => { const b = await readBody(event); exec(b.cmd); }); // EXPECT: CMD_INJ
export const h3q = eventHandler((event) => { exec(getQuery(event).cmd as string); }); // EXPECT: CMD_INJ
new Elysia().post('/e', ({ body }: any) => { exec(body.cmd); }); // EXPECT: CMD_INJ
const oak = new Router();
oak.post('/o', async (ctx) => { const b = await ctx.request.body.json(); exec(b.cmd); }); // EXPECT: CMD_INJ
