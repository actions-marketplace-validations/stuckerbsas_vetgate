const https = require('https');

const agent = new https.Agent({ rejectUnauthorized: false });

function get(path) {
  return new Promise((resolve, reject) => {
    https.get({ host: 'api.partner.com', path, agent }, resolve).on('error', reject);
  });
}

module.exports = { get };
