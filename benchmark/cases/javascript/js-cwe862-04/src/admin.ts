import Fastify from 'fastify';
const app = Fastify();

app.get('/admin/reports', { preHandler: [app.authenticate] }, async () => {
  return { reports: [] };
});

app.listen({ port: 3000 });
