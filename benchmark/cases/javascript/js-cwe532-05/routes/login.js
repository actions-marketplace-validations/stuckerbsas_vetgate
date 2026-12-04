const express = require('express');
const router = express.Router();

router.post('/login', async (req, res) => {
  const { username } = req.body;
  console.warn('login attempt for', username);
  res.sendStatus(401);
});

module.exports = router;
