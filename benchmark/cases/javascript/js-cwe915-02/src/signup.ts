import Fastify from 'fastify';
import { prisma } from './db';

const app = Fastify();

app.post('/signup', async (request, reply) => {
  const { email, name, isAdmin } = request.body as { email: string; name: string; isAdmin: boolean };
  const user = await prisma.user.create({ data: { email, name, isAdmin } });
  return reply.code(201).send(user);
});

app.listen({ port: 3000 });
