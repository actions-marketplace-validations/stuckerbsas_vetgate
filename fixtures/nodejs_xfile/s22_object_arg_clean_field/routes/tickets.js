const router = require('express').Router();
const tickets = require('../services/tickets');
router.post('/tickets', async (req, res) => {
  await tickets.create({ title: req.body.title, owner: 7 });
  res.sendStatus(201);
});
module.exports = router;
