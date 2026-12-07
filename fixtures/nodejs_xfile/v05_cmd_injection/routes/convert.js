const router = require('express').Router();
const converter = require('../lib/converter');
router.post('/convert', (req, res) => {
  converter.toPdf(req.body.file, (err) => res.json({ ok: !err }));
});
module.exports = router;
