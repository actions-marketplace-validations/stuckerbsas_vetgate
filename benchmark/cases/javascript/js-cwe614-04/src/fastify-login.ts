import Fastify from 'fastify';
const app = Fastify();

app.post('/login', async (request, reply) => {
  reply.setCookie('sessionId', 'xyz', { path: '/', secure: false });
  return { ok: true };
});

app.listen({ port: 3000 });
