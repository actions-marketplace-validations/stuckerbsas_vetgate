const router = require('express').Router();
const { getJson } = require('../lib/api');
router.get('/proxy', async (req, res) => {
  res.json(await getJson(req.query.resource));
});
module.exports = router;
