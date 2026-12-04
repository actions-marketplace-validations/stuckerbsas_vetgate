const Router = require('koa-router');
const router = new Router();
const HOSTS = ['cdn.example.com', 'img.example.com'];

function isAllowedHost(u) {
  try {
    return HOSTS.includes(new URL(u).hostname);
  } catch (e) {
    return false;
  }
}

router.get('/proxy', async (ctx) => {
  const target = ctx.query.target;
  if (!isAllowedHost(target)) ctx.throw(400, 'host not allowed');
  const r = await fetch(target);
  ctx.body = Buffer.from(await r.arrayBuffer());
});

module.exports = router;
