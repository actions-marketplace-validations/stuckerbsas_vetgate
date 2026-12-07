const fs = require('fs');

// file.path is where multer wrote the temp file: chosen by the server, not by the client
async function storeUploads(files) {
  for (const file of files) {
    const data = await fs.promises.readFile(file.path);
    await fs.promises.unlink(file.path);
    console.log(file.size, data.length);
  }
}

module.exports = { storeUploads };
