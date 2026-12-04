const Router = require('koa-router');
const fs = require('fs');
const path = require('path');
const router = new Router();
const UPLOAD_DIR = path.join(__dirname, '..', 'static', 'docs');

function fileFilter(file) {
  return ['.pdf', '.docx'].includes(path.extname(file.originalname).toLowerCase());
}

router.post('/docs', async (ctx) => {
  const file = ctx.request.files.doc;
  if (!fileFilter(file)) ctx.throw(415);
  fs.renameSync(file.filepath, path.join(UPLOAD_DIR, 'doc-' + Date.now() + path.extname(file.originalname)));
  ctx.body = { ok: true };
});

module.exports = router;
