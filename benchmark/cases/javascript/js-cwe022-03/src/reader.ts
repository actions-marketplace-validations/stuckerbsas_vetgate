import Fastify from 'fastify';
import fs from 'node:fs';

const app = Fastify();

app.get('/read', async (request, reply) => {
  const { f } = request.query as { f: string };
  const stream = fs.createReadStream('./data/' + f);
  reply.type('application/octet-stream');
  return reply.send(stream);
});

app.listen({ port: 3000 });
