const router = require('express').Router();
const calc = require('../lib/calc');
router.get('/calc', (req, res) => {
  res.json({ result: calc.run(req.query.expr) });
});
module.exports = router;
