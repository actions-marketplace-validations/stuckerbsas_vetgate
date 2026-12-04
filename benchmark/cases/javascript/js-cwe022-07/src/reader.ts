import Fastify from 'fastify';
import fs from 'node:fs';

const app = Fastify();

app.get('/report', async (request, reply) => {
  const { year } = request.query as { year?: string };
  const stream = fs.createReadStream('./data/report-' + String(Number(year)) + '.csv');
  reply.type('text/csv');
  return reply.send(stream);
});

app.listen({ port: 3000 });
