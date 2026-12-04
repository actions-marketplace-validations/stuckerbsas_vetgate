const express = require('express');
const requireLogin = require('../middleware/requireLogin');
const requireRole = require('../middleware/requireRole');
const User = require('../models/user');
const router = express.Router();

router.get('/admin/users', requireLogin, requireRole('admin'), async (req, res) => {
  res.json(await User.find().limit(100));
});

module.exports = router;
