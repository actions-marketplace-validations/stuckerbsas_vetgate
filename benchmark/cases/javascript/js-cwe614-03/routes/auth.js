const Router = require('koa-router');
const router = new Router();

router.post('/auth', async (ctx) => {
  ctx.cookies.set('auth_token', 'tok', { httpOnly: false, secure: false });
  ctx.status = 204;
});

module.exports = router;
