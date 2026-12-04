const router = require('express').Router();
router.post('/t', (req, res) => {
  const t = req.body.title.replace(/"(?:[^"\\]+|\\.)*"/g, '');
  res.json({ t });
});
module.exports = router;
