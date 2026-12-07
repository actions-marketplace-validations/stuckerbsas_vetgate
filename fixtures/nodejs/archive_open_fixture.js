// FIXTURE-RULES: PATH_TRAVERSAL
const fs = require('fs');
const path = require('path');
const unzipper = require('unzipper');

async function unpack(buf, dir) {
  const directory = await unzipper.Open.buffer(buf);
  for (const entry of directory.files) {
    fs.writeFileSync(path.join(dir, entry.path), 'x'); // EXPECT: PATH_TRAVERSAL
  }
}
module.exports = { unpack };
