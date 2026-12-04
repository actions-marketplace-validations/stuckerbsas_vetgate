import Fastify from 'fastify';

const app = Fastify();
const settings: Record<string, any> = { general: {}, mail: {} };

app.patch('/settings/:section/:key', async (request) => {
  const p = request.params as { section: string; key: string };
  const body = request.body as { v: unknown };
  settings[p.section][p.key] = body.v;
  return settings;
});

app.listen({ port: 3000 });
