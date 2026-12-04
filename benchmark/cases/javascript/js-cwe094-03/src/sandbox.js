const vm = require('vm');
const Koa = require('koa');
const app = new Koa();

app.use(async (ctx) => {
  const code = ctx.request.body.script;
  const sandbox = { out: [], Math };
  const value = vm.runInNewContext(code, sandbox, { timeout: 50 });
  ctx.body = { value, out: sandbox.out };
});

app.listen(4000);
