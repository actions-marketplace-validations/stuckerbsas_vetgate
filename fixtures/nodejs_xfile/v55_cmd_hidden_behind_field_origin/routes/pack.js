const express = require('express');
const packer = require('../lib/packer');
const r = express.Router();
r.post('/', async (req, res) => {
  const { name } = req.body || {};
  if (!name || typeof name !== 'string') return res.status(400).end();
  await packer.pack({ base: '/data', name });
  res.sendStatus(201);
});
module.exports = r;
