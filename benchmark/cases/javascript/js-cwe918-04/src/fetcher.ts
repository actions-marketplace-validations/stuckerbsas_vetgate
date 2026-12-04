import Fastify from 'fastify';

const app = Fastify();

async function pull(u: string) {
  const r = await fetch(u, { redirect: 'follow' });
  return r.text();
}

app.post('/import', async (request) => {
  const { source } = request.body as { source: string };
  const text = await pull(source);
  return { length: text.length };
});

app.listen({ port: 3000 });
