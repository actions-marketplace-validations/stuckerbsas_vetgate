import Fastify from 'fastify';

const app = Fastify();
const settings = { theme: 'light', pageSize: 20 };

app.patch('/settings', async (request) => {
  const body = request.body as { theme?: string; pageSize?: number };
  if (body.theme) settings.theme = String(body.theme);
  if (body.pageSize) settings.pageSize = Number(body.pageSize);
  return settings;
});

app.listen({ port: 3000 });
