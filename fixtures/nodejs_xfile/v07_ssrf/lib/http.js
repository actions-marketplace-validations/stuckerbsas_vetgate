const axios = require('axios');
async function fetchJson(url) {
  const r = await axios.get(url); // EXPECT: SSRF
  return r.data;
}
module.exports = { fetchJson };
