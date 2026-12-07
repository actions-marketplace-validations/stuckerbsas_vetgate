const express = require('express');
const { PackageStore } = require('../lib/store');
const store = new PackageStore('/srv/data');
const router = express.Router();

router.delete('/pkg', async (req, res) => {
  await store.remove(req.query.name);
  res.json({ ok: true });
});

module.exports = router;
