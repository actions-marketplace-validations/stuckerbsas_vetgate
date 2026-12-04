const express = require('express');
const User = require('../models/user');
const requireAdmin = require('../middleware/requireAdmin');
const router = express.Router();

router.post('/admin/users', requireAdmin, async (req, res) => {
  const user = await User.create({ email: req.body.email, role: req.body.role });
  res.status(201).json({ id: user.id });
});

module.exports = router;
