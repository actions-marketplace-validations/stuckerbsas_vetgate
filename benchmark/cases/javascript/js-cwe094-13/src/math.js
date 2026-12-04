const add = new Function('a', 'b', 'return a + b');

function decodeLabel(s) {
  return Buffer.from(s, 'base64').toString('utf8').toUpperCase();
}

module.exports = { add, decodeLabel };
