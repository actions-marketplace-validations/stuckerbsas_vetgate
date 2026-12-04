const express = require('express');
const User = require('../models/user');
const router = express.Router();

router.get('/export/users', async (req, res) => {
  const page = Math.max(1, Number(req.query.page) || 1);
  const users = await User.find({ orgId: req.user.orgId }).skip((page - 1) * 500).limit(500);
  res.attachment('users.csv');
  res.send(users.map((u) => [u.id, u.email].join(',')).join('\n'));
});

module.exports = router;
