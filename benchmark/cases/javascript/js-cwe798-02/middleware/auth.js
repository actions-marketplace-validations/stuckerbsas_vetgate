const jwt = require('jsonwebtoken');

function requireAuth(req, res, next) {
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, 'k3y-f0r-pr0d-2024-do-not-share');
    next();
  } catch (e) {
    res.sendStatus(401);
  }
}

module.exports = { requireAuth };
