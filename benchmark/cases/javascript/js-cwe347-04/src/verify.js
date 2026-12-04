const jsonwebtoken = require('jsonwebtoken');

function check(token, key) {
  return jsonwebtoken.verify(token, key, { algorithms: ['HS256', 'none'] });
}

module.exports = { check };
