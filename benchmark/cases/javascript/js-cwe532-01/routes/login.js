const express = require('express');
const router = express.Router();

router.post('/login', async (req, res) => {
  const { username, password } = req.body;
  console.log('login attempt', username, password);
  res.sendStatus(401);
});

module.exports = router;
