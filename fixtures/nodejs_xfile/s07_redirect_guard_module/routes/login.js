const router = require('express').Router();
const { localPath } = require('../lib/redirects');
router.get('/after-login', (req, res) => {
  res.redirect(localPath(req.query.next));
});
module.exports = router;
