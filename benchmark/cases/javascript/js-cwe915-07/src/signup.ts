import Fastify from 'fastify';
import { prisma } from './db';

const app = Fastify();

app.post('/signup', async (request, reply) => {
  const { email, name } = request.body as { email: string; name: string };
  const user = await prisma.user.create({ data: { email, name, role: 'USER' } });
  const admins = await prisma.user.findMany({ where: { role: (request.query as any).role } });
  return reply.code(201).send({ user, adminCount: admins.length });
});

app.listen({ port: 3000 });
