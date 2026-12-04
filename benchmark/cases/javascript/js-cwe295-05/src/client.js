const https = require('https');
const fs = require('fs');

const agent = new https.Agent({ ca: fs.readFileSync('/etc/ssl/partner-ca.pem'), rejectUnauthorized: true });

function get(path) {
  return new Promise((resolve, reject) => {
    https.get({ host: 'api.partner.com', path, agent }, resolve).on('error', reject);
  });
}

module.exports = { get };
