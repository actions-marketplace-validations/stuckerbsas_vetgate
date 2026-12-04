const express = require('express');
const router = express.Router();

router.post('/theme', (req, res) => {
  res.cookie('theme', req.body.theme === 'dark' ? 'dark' : 'light', { httpOnly: false, secure: false });
  res.sendStatus(204);
});

module.exports = router;
