const logger = require('../logger');
exports.record = async (id) => {
  logger.info('order viewed');
  return { id: Number(id) };
};
