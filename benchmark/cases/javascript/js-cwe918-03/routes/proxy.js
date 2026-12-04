const Router = require('koa-router');
const http = require('http');
const router = new Router();

router.get('/proxy', async (ctx) => {
  const target = ctx.query.target;
  await new Promise((resolve) => {
    http.get(target, (r) => { ctx.body = r; resolve(); });
  });
});

module.exports = router;
