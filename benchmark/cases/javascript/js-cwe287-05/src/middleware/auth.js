const jwt = require('jsonwebtoken');

if (process.env.NODE_ENV === 'development') {
  console.debug('auth middleware loaded in development mode');
}

const isAuthEnabled = () => true;

module.exports = function auth(req, res, next) {
  if (!isAuthEnabled()) return res.status(503).end();
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  req.user = jwt.verify(token, process.env.JWT_SECRET);
  return next();
};
