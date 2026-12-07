const router = require('express').Router();
const { isAllowedHost } = require('../lib/hosts');
const axios = require('axios');
router.get('/proxy', async (req, res) => {
  const target = req.query.url;
  if (!isAllowedHost(target)) return res.status(400).end();
  res.json((await axios.get(target)).data);
});
module.exports = router;
