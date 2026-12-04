const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcrypt');
const User = mongoose.model('User', new mongoose.Schema({ email: String, hash: String }));
const router = express.Router();

router.post('/login', async (req, res) => {
  const email = String(req.body.email);
  const user = await User.findOne({ email });
  if (!user || !(await bcrypt.compare(String(req.body.password), user.hash))) {
    return res.status(401).json({ error: 'invalid credentials' });
  }
  res.json({ id: user._id });
});

module.exports = router;
