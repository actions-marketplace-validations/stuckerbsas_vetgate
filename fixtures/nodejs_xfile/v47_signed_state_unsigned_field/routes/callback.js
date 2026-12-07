const router = require('express').Router();
const { decodeState } = require('../lib/state');
router.get('/callback', (req, res) => {
  const state = decodeState(req);
  if (!state) return res.status(400).end();
  res.redirect(state.returnTo); // EXPECT: OPEN_REDIRECT
});
module.exports = router;
