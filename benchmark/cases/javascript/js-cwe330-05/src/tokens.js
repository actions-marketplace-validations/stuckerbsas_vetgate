const crypto = require('crypto');

function newSessionToken() {
  return crypto.randomBytes(32).toString('hex');
}

function newId() {
  return crypto.randomUUID();
}

module.exports = { newSessionToken, newId };
