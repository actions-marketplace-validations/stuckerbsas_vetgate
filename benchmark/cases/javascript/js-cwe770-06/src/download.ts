import Fastify from 'fastify';
import { prisma } from './db';

const app = Fastify();

app.get('/admin/download/orders', { preHandler: [app.requireAdmin] }, async (request, reply) => {
  const orders = await prisma.order.findMany();
  reply.header('content-disposition', 'attachment; filename="orders.json"');
  return orders;
});

app.listen({ port: 3000 });
