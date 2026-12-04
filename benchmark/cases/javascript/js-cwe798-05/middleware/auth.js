const jwt = require('jsonwebtoken');

const API_KEY_HEADER = 'x-api-key';
const TOKEN_TYPE = 'Bearer';

function requireAuth(req, res, next) {
  const token = (req.headers.authorization || '').replace(TOKEN_TYPE + ' ', '');
  if (!req.headers[API_KEY_HEADER]) return res.sendStatus(401);
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    next();
  } catch (e) {
    res.sendStatus(401);
  }
}

module.exports = { requireAuth };
