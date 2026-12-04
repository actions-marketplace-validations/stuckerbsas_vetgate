const multer = require('multer');
const crypto = require('crypto');
const path = require('path');

const storage = multer.diskStorage({
  destination: (req, file, cb) => cb(null, '/var/app-data/uploads'),
  filename: (req, file, cb) => cb(null, crypto.randomUUID()),
});

module.exports = multer({ storage });
