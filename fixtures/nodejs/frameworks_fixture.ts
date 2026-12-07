// FIXTURE-RULES: CMD_INJ
import Hapi from '@hapi/hapi';
// Request sources of each framework reaching one fixed sink (shell exec).
import { exec } from 'child_process';

// Fastify
export function fastifyRoutes(fastify: any) {
  fastify.get('/f', async (request: any, reply: any) => { exec(request.query.cmd); }); // EXPECT: CMD_INJ
  fastify.post('/f2', async (req: any, reply: any) => { const { cmd } = req.body as { cmd: string }; exec(cmd); }); // EXPECT: CMD_INJ
  fastify.get('/f3/:id', { schema: {} }, async (req: any) => { exec(req.params.id); }); // EXPECT: CMD_INJ
}
// Koa
export function koaRoutes(router: any) {
  router.get('/k', async (ctx: any) => { exec(ctx.query.cmd); }); // EXPECT: CMD_INJ
  router.post('/k2', async (ctx: any) => { exec(ctx.request.body.cmd); }); // EXPECT: CMD_INJ
  router.get('/k3/:id', async (ctx: any) => { exec(ctx.params.id); }); // EXPECT: CMD_INJ
}
// Hapi
export const hapiRoutes = [
  { method: 'GET', path: '/h', handler: (request: any, h: any) => { exec(request.query.cmd); return 'ok'; } }, // EXPECT: CMD_INJ
  { method: 'POST', path: '/h2', handler: async (request: any) => { exec(request.payload.cmd); return 'ok'; } }, // EXPECT: CMD_INJ
];
// Next.js route handlers / server actions / pages API
export async function GET(request: Request) {
  const cmd = new URL(request.url).searchParams.get('cmd')!;
  exec(cmd); // EXPECT: CMD_INJ
  return new Response('ok');
}
export async function POST(request: Request) {
  const body = await request.json();
  exec(body.cmd); // EXPECT: CMD_INJ
  return Response.json({});
}
export async function runAction(formData: FormData) {
  'use server';
  exec(formData.get('cmd') as string); // EXPECT: CMD_INJ
}
export default function handler(req: any, res: any) { exec(req.query.cmd); res.end(); } // EXPECT: CMD_INJ
// Remix
export async function action({ request }: { request: Request }) {
  const form = await request.formData();
  exec(String(form.get('cmd'))); // EXPECT: CMD_INJ
  return null;
}
export async function loader({ request, params }: { request: Request; params: any }) {
  exec(params.cmd); // EXPECT: CMD_INJ
  const url = new URL(request.url);
  exec(url.searchParams.get('c')!); // EXPECT: CMD_INJ
  return null;
}
// SvelteKit
export const actions = {
  default: async ({ request }: { request: Request }) => {
    const data = await request.formData();
    exec(data.get('cmd') as string); // EXPECT: CMD_INJ
  },
};
export async function load({ url, params }: any) { exec(url.searchParams.get('c')); exec(params.slug); } // EXPECT: CMD_INJ
// Hono
export function honoApp(app: any) {
  app.get('/x', (c: any) => { exec(c.req.query('cmd')); return c.text('ok'); }); // EXPECT: CMD_INJ
  app.post('/y', async (c: any) => { const b = await c.req.json(); exec(b.cmd); return c.text('ok'); }); // EXPECT: CMD_INJ
  app.get('/z/:id', (c: any) => { exec(c.req.param('id')); return c.text('ok'); }); // EXPECT: CMD_INJ
}
// tRPC
export const router = t.router({
  run: t.procedure.input(z.object({ cmd: z.string() })).mutation(({ input }: any) => { exec(input.cmd); }), // EXPECT: CMD_INJ
  run2: t.procedure.input(z.string()).query(async ({ input, ctx }: any) => { exec(input); }), // EXPECT: CMD_INJ
});
// GraphQL resolvers
export const resolvers = {
  Mutation: { run: (_: any, args: { cmd: string }) => { exec(args.cmd); } }, // EXPECT: CMD_INJ
  Query: { run: async (parent: any, { cmd }: any, ctx: any) => { exec(cmd); } }, // EXPECT: CMD_INJ
};
// Lambda / Cloudflare Worker
export const lambda = async (event: APIGatewayProxyEvent) => {
  exec(event.queryStringParameters.cmd); // EXPECT: CMD_INJ
  exec(JSON.parse(event.body).cmd); // EXPECT: CMD_INJ
};
export default {
  async fetch(request: Request, env: any) {
    const u = new URL(request.url);
    exec(u.searchParams.get('c')!); // EXPECT: CMD_INJ
    return new Response('ok');
  },
};
// Socket.IO / ws
export function sockets(io: any, wss: any) {
  io.on('connection', (socket: any) => {
    socket.on('run', (cmd: string) => { exec(cmd); }); // EXPECT: CMD_INJ
    socket.on('run2', (msg: any, ack: any) => { exec(msg.cmd); }); // EXPECT: CMD_INJ
  });
  wss.on('connection', (ws: any) => {
    ws.on('message', (data: any) => { exec(data.toString()); }); // EXPECT: CMD_INJ
  });
}
// Queue consumers
export function queues(Worker: any, consumer: any) {
  new Worker('q', async (job: any) => { exec(job.data.cmd); }); // EXPECT: CMD_INJ
  consumer.run({ eachMessage: async ({ message }: any) => { exec(message.value.toString()); } }); // EXPECT: CMD_INJ
}
// Express safe twin: fixed command
export function safeTwin(app: any) { app.get('/s', (req: any, res: any) => { exec('uptime'); res.end(); }); }
