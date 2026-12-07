const got = require('got');
exports.send = async (url, payload) => {
  await got.post(url, { json: payload }); // EXPECT: SSRF
};
