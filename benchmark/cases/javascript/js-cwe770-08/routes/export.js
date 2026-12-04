const express = require('express');
const User = require('../models/user');
const router = express.Router();

router.get('/export/users', async (req, res) => {
  const users = await User.find({});
  res.attachment('users.csv');
  res.send(users.map((u) => [u.id, u.email].join(',')).join('\n'));
});

module.exports = router;
