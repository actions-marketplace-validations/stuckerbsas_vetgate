const crypto = require('crypto');
exports.enc = (key, data) => {
  const c = crypto.createCipheriv('aes-128-ecb', key, null);
  return Buffer.concat([c.update(data), c.final()]);
};
