const Router = require('koa-router');
const { spawn } = require('child_process');
const router = new Router();

router.get('/thumb', async (ctx) => {
  const size = ctx.query.size;
  const child = spawn('convert', ['in.png', '-resize', size, 'out.png']);
  await new Promise((resolve) => child.on('close', resolve));
  ctx.body = { done: true };
});

module.exports = router;
