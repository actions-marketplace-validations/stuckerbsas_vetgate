const express = require('express');
const router = express.Router();

router.post('/signin', (req, res) => {
  const { returnTo } = req.body;
  req.session.user = { name: req.body.user };
  res.redirect(302, `${returnTo}`);
});

module.exports = router;
