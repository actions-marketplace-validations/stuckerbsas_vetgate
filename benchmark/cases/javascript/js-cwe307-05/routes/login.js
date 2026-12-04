const express = require('express');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcrypt');
const User = require('../models/user');
const router = express.Router();

const limiter = rateLimit({ windowMs: 15 * 60 * 1000, max: 10 });

router.post('/login', limiter, async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  if (!user || !(await bcrypt.compare(req.body.password, user.hash))) {
    return res.status(401).json({ error: 'invalid credentials' });
  }
  res.json({ token: sign(user) });
});

module.exports = router;
