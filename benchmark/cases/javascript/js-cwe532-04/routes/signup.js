const Router = require('koa-router');
const router = new Router();

router.post('/signup', async (ctx) => {
  const { email, password } = ctx.request.body;
  ctx.log.info({ msg: 'new signup', email, password });
  ctx.status = 201;
});

module.exports = router;
