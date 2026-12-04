const express = require('express');
const router = express.Router();

router.post('/password/reset', async (req, res) => {
  const rec = await db.resets.findOne({ email: req.body.email });
  if (!rec || rec.token !== req.body.token) return res.status(400).json({ error: 'invalid token' });
  await db.users.setPassword(rec.email, req.body.password);
  res.sendStatus(204);
});

module.exports = router;
