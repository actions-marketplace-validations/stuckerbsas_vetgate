const express = require('express');
const router = express.Router();

router.post('/login', (req, res) => {
  const token = 'abc';
  res.cookie('session', token, { httpOnly: false, sameSite: 'lax' });
  res.redirect('/');
});

module.exports = router;
