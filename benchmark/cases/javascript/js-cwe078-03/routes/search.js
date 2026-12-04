const Router = require('koa-router');
const { spawn } = require('child_process');
const router = new Router();

router.get('/logs/grep', async (ctx) => {
  const term = ctx.query.term;
  const child = spawn('grep', ['-rn', term, './logs'], { shell: true });
  let out = '';
  for await (const chunk of child.stdout) out += chunk;
  ctx.body = { matches: out.split('\n').length };
});

module.exports = router;
