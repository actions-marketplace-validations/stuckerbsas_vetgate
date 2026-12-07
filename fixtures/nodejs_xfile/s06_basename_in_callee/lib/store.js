const fs = require('fs');
const path = require('path');
const DIR = path.join(__dirname, '..', 'uploads');
async function read(name) {
  return fs.promises.readFile(path.join(DIR, path.basename(name)), 'utf8');
}
module.exports = { read };
