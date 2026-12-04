const router = require('express').Router();
const TAG = new RegExp('^(a|a)*$');
router.get('/s', (req, res) => {
  const q = req.query.q;
  if (TAG.test(q)) res.send('x');
  else res.send('y');
});
module.exports = router;
