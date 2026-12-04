const router = require('express').Router();
router.delete('/account', (req, res) => {
  if (!req.session.user) return res.sendStatus(401);
  db.remove(req.session.user.id);
  res.sendStatus(204);
});
module.exports = router;
