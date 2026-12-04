const tls = require('tls');

function open(host) {
  return tls.connect({ host, port: 8443, servername: host }, () => {
    console.error('connected');
  });
}

module.exports = { open };
