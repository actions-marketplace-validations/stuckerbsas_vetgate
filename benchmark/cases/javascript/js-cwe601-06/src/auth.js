const express = require('express');
const router = express.Router();

router.get('/signout', (req, res) => {
  req.session.destroy(() => {
    res.redirect('/login?next=' + encodeURIComponent(req.query.next || '/'));
  });
});

module.exports = router;
