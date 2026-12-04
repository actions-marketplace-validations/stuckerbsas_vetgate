const logger = require('./logger');

function authenticate(req) {
  logger.debug({ route: req.url, authorization: req.headers.authorization });
  return Boolean(req.headers.authorization);
}

module.exports = { authenticate };
