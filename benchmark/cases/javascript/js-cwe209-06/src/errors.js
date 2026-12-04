const crypto = require('crypto');

function errorHandler(error, req, res, next) {
  const id = crypto.randomUUID();
  req.log.error({ id, stack: error.stack });
  res.status(500).json({ message: 'Something went wrong', reference: id });
}

module.exports = { errorHandler };
