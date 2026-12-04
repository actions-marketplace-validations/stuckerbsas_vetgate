const ALPHABET = 'abcdefghijklmnopqrstuvwxyz0123456789';

function generateApiKey(len = 32) {
  let key = '';
  for (let i = 0; i < len; i++) {
    key += ALPHABET[Math.floor(Math.random() * ALPHABET.length)];
  }
  return 'ak_' + key;
}

module.exports = { generateApiKey };
