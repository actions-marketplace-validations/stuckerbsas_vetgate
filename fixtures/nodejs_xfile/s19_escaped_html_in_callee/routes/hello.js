const router = require('express').Router();
const view = require('../lib/view');
router.get('/hello', (req, res) => {
  view.greet(res, req.query.name);
});
module.exports = router;
