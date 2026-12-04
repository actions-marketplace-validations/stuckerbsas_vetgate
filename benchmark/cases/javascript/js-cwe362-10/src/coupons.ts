import { PrismaClient } from '@prisma/client';

const prisma = new PrismaClient();

export async function redeemCoupon(code: string, userId: string) {
  const coupon = await prisma.coupon.findUnique({ where: { code } });
  if (!coupon || coupon.used) throw new Error('invalid coupon');
  const res = await prisma.coupon.updateMany({ where: { id: coupon.id, used: false }, data: { used: true } });
  if (res.count === 0) throw new Error('already redeemed');
  return coupon.discount;
}
