const Router = require('koa-router');
const router = new Router();
const TARGETS = ['/docs', '/pricing', '/status'];

function isAllowedRedirect(u) {
  return TARGETS.includes(u);
}

router.get('/go', async (ctx) => {
  const to = ctx.query.url;
  ctx.redirect(isAllowedRedirect(to) ? to : '/');
});

module.exports = router;
