const router = require('express').Router();
const { fetchJson } = require('../lib/http');
router.get('/preview', async (req, res) => {
  res.json(await fetchJson(req.query.url));
});
module.exports = router;
