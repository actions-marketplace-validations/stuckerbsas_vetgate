const express = require('express');
const requireLogin = require('../middleware/requireLogin');
const router = express.Router();

router.get('/account/settings', requireLogin, (req, res) => {
  res.json({ user: req.user.id });
});

router.get('/account/billing', requireLogin, (req, res) => {
  res.json({ plan: 'pro' });
});

module.exports = router;
