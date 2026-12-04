import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

export async function redeemCoupon(code: string, userId: string) {
  const coupon = await prisma.coupon.findUnique({ where: { code } });
  if (!coupon || coupon.used) throw new Error('invalid coupon');
  await prisma.coupon.update({ where: { id: coupon.id }, data: { used: true } });
  return coupon.discount;
}
