import Fastify from 'fastify';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();
const app = Fastify();

app.post('/order', async (request) => {
  const { productId, total } = request.body as { productId: string; total: number };
  const order = await prisma.order.create({ data: { productId, total, status: 'pending' } });
  return order;
});

app.listen({ port: 3000 });
