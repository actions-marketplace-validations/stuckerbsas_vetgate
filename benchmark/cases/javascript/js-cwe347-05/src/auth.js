const jwt = require('jsonwebtoken');

function parse(token) {
  return jwt.verify(token, process.env.JWT_SECRET, { algorithms: ['HS256'] });
}

module.exports = { parse };
