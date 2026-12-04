const cors = require('cors');

const ALLOWED = new Set(['https://app.example.com']);

module.exports = cors({
  origin: (origin, callback) => callback(null, !origin || ALLOWED.has(origin)),
  credentials: true,
});
