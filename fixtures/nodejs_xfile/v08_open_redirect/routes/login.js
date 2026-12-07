const router = require('express').Router();
const nav = require('../lib/nav');
router.get('/after-login', (req, res) => {
  nav.go(res, req.query.next);
});
module.exports = router;
