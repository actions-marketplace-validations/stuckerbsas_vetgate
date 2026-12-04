const tls = require('tls');

function open(host) {
  return tls.connect({ host, port: 8443, rejectUnauthorized: false }, () => {
    console.error('connected');
  });
}

module.exports = { open };
