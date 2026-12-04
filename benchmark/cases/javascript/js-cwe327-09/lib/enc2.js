const crypto = require('crypto');
const IV = Buffer.alloc(16);
exports.enc = (key, data) => {
  const c = crypto.createCipheriv('aes-256-cbc', key, IV);
  return Buffer.concat([c.update(data), c.final()]);
};
