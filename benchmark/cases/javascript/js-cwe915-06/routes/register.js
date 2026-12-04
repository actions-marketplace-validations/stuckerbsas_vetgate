const express = require('express');
const User = require('../models/user');
const router = express.Router();
const ROLES = ['viewer', 'editor'];

router.post('/register', async (req, res) => {
  const { email, password, role } = req.body;
  const finalRole = ROLES.includes(role) ? role : 'viewer';
  const user = await User.create({ email, password, role: finalRole });
  res.status(201).json({ id: user.id });
});

module.exports = router;
