import { PrismaClient } from '@prisma/client';
const prisma = new PrismaClient();

export async function applyVoucher(code: string) {
  const coupon = await prisma.coupon.findUnique({ where: { code } });
  if (!coupon) throw new Error('unknown');
  if (coupon.uses >= coupon.maxUses) throw new Error('exhausted');
  await prisma.coupon.update({ where: { code }, data: { uses: { increment: 1 } } });
  return coupon.discount;
}
