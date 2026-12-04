const Router = require('koa-router');
const fs = require('fs');
const path = require('path');
const router = new Router();
const UPLOAD_DIR = path.join(__dirname, '..', 'static', 'docs');

router.post('/docs', async (ctx) => {
  const file = ctx.request.files.doc;
  fs.renameSync(file.filepath, path.join(UPLOAD_DIR, file.originalname));
  ctx.body = { ok: true };
});

module.exports = router;
