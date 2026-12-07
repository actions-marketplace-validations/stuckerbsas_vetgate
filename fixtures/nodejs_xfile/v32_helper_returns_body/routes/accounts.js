const router = require('express').Router();
const { readBody } = require('../lib/input');
const db = require('../db');
router.post('/accounts', async (req, res) => {
  const body = readBody(req);
  await db.query(`INSERT INTO accounts (name) VALUES ('${body.name}')`); // EXPECT: SQL_INJ
  res.sendStatus(201);
});
module.exports = router;
