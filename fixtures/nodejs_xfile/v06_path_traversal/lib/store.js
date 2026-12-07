const fs = require('fs');
const path = require('path');
const DIR = path.join(__dirname, '..', 'uploads');
async function read(name) {
  return fs.promises.readFile(path.join(DIR, name), 'utf8'); // EXPECT: PATH_TRAVERSAL
}
module.exports = { read };
