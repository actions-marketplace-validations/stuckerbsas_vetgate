import Fastify from 'fastify';
import knex from 'knex';

const db = knex({ client: 'pg', connection: process.env.DATABASE_URL });
const app = Fastify();

app.get('/orders/:id', async (request, reply) => {
  const { id } = request.params as { id: string };
  const result = await db.raw(`SELECT * FROM orders WHERE id = ${id}`);
  return result.rows;
});

app.listen({ port: 3000 });
