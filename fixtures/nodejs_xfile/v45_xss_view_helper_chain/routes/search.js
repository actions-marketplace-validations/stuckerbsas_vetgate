const router = require('express').Router();
const { page } = require('../views/page');
router.get('/search', (req, res) => {
  const term = String(req.query.q || '').trim();
  res.type('html').send(page(term)); // EXPECT: XSS_RAW_HTML
});
module.exports = router;
