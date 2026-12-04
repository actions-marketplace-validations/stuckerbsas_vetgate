const express = require('express');
const bcrypt = require('bcrypt');
const User = require('../models/user');
const router = express.Router();

router.post('/register', async (req, res) => {
  const hash = await bcrypt.hash(req.body.password, 12);
  const user = await User.create({ email: req.body.email, password: hash, role: req.body.role });
  res.status(201).json({ id: user.id });
});

module.exports = router;
