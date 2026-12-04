const Router = require('koa-router');
const User = require('../models/user');
const router = new Router();

router.put('/profile', async (ctx) => {
  const updated = await User.findByIdAndUpdate(ctx.state.user.id, { name: ctx.request.body.name, isAdmin: ctx.request.body.isAdmin });
  ctx.body = updated;
});

module.exports = router;
