const jwt = require('jsonwebtoken');

module.exports = function auth(req, res, next) {
  if (process.env.SKIP_AUTH === 'true') return next();
  const token = (req.headers.authorization || '').replace('Bearer ', '');
  try {
    req.user = jwt.verify(token, process.env.JWT_SECRET);
    return next();
  } catch (err) {
    return res.status(401).end();
  }
};
