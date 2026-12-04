import Fastify from 'fastify';
import postgres from 'postgres';

const sql = postgres(process.env.DATABASE_URL as string);
const app = Fastify();

app.get('/orders/:id', async (request) => {
  const { id } = request.params as { id: string };
  const rows = await sql`SELECT * FROM orders WHERE id = ${id}`;
  return rows;
});

app.listen({ port: 3000 });
