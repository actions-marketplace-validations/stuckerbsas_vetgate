import Fastify from 'fastify';
import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();
const app = Fastify();

app.post('/order', async (request) => {
  const { productId, quantity } = request.body as { productId: string; quantity: number };
  const product = await prisma.product.findUniqueOrThrow({ where: { id: productId } });
  const total = product.price * Number(quantity);
  return prisma.order.create({ data: { productId, total, status: 'pending' } });
});

app.listen({ port: 3000 });
