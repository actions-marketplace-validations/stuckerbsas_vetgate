const express = require('express');
const requireLogin = require('../middleware/requireLogin');
const User = require('../models/user');
const router = express.Router();

router.get('/admin/users', requireLogin, async (req, res) => {
  res.json(await User.find().limit(100));
});

module.exports = router;
