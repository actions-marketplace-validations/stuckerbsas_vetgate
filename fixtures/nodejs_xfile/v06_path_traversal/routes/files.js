const router = require('express').Router();
const store = require('../lib/store');
router.get('/files/:name', async (req, res) => {
  res.send(await store.read(req.params.name));
});
module.exports = router;
