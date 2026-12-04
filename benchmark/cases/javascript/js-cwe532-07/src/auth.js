const logger = require('./logger');

function authenticate(req) {
  const present = Boolean(req.headers.authorization);
  logger.debug({ route: req.url, hasAuth: present });
  return present;
}

module.exports = { authenticate };
