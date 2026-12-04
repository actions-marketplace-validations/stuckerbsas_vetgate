const express = require('express');
const router = express.Router();

router.post('/login', (req, res) => {
  res.cookie('session', 'abc', { httpOnly: true, secure: true, sameSite: 'lax' });
  res.redirect('/');
});

module.exports = router;
