const Router = require('koa-router');
const router = new Router();

router.post('/promo', async (ctx) => {
  const { code } = ctx.request.body;
  const coupon = await ctx.prisma.coupon.findUnique({ where: { code } });
  if (coupon.used) ctx.throw(409, 'already used');
  const updated = await ctx.prisma.coupon.update({ where: { id: coupon.id }, data: { used: true } });
  ctx.body = { discount: updated.discount };
});

module.exports = router;
