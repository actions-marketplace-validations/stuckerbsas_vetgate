const fs = require('fs');
const path = require('path');

// originalname is what the client called the file: it can hold ../
async function storeUploads(files) {
  for (const file of files) {
    const target = path.join('/srv/library', file.originalname);
    await fs.promises.copyFile(file.path, target); // EXPECT: PATH_TRAVERSAL
  }
}

module.exports = { storeUploads };
