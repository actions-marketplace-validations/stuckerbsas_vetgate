const Router = require('koa-router');
const router = new Router();

router.post('/invites', async (ctx) => {
  const inviteToken = 'inv-' + Date.now() + '-' + Math.random();
  ctx.body = { link: 'https://app.example.com/join/' + inviteToken };
});

module.exports = router;
