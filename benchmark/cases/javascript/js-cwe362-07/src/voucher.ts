import { PrismaClient } from '@prisma/client';
const prisma = new PrismaClient();

export async function applyVoucher(code: string) {
  return prisma.$transaction(async (tx) => {
    const coupon = await tx.coupon.findUnique({ where: { code } });
    if (!coupon || coupon.used) throw new Error('unavailable');
    await tx.coupon.update({ where: { code }, data: { used: true } });
    return coupon.discount;
  }, { isolationLevel: 'Serializable' });
}
