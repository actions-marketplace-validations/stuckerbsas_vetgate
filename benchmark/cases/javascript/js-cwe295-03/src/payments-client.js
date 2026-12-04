const axios = require('axios');
const https = require('https');

async function charge(body) {
  const client = axios.create({
    baseURL: 'https://pay.internal.example.com',
    httpsAgent: new https.Agent({ rejectUnauthorized: false }),
  });
  const r = await client.post('/charge', body);
  return r.data;
}

module.exports = { charge };
