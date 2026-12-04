import Fastify from 'fastify';
const app = Fastify();

app.get('/health', async (request, reply) => {
  try {
    await db.ping();
    return { ok: true };
  } catch (err) {
    request.log.error(err);
    return reply.code(503).send({ ok: false });
  }
});

app.listen({ port: 3000 });
