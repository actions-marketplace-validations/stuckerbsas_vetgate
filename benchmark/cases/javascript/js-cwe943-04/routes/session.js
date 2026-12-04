const Router = require('koa-router');
const mongoose = require('mongoose');
const Session = mongoose.model('Session', new mongoose.Schema({ token: String }));
const router = new Router();

router.post('/logout', async (ctx) => {
  await Session.deleteMany({ token: ctx.request.body.token });
  ctx.status = 204;
});

module.exports = router;
