import Fastify from 'fastify';
const app = Fastify();

app.get('/health', async (request, reply) => {
  try {
    await db.ping();
    return { ok: true };
  } catch (err: any) {
    return reply.code(500).send({ ok: false, detail: err.message });
  }
});

app.listen({ port: 3000 });
