// FIXTURE-RULES: PATH_TRAVERSAL
const fs = require("fs");
const path = require("path");
const unzip = require("unzip");

fs.createReadStream("a.zip").pipe(unzip.Parse()).on("entry", (entry) => {
  const fileName = entry.path;
  entry.pipe(fs.createWriteStream(fileName)); // EXPECT: PATH_TRAVERSAL
});

fs.createReadStream("b.zip").pipe(unzip.Parse()).on("entry", (entry) => {
  const fileName = entry.path;
  if (fileName.indexOf("..") == -1) {
    entry.pipe(fs.createWriteStream(fileName)); // SAFE: traversal rejected
  }
  fs.createWriteStream(path.join("/out", path.join("/", fileName))); // SAFE: rooted before joining
  fs.createWriteStream(path.basename(fileName)); // SAFE: base name only
});

fs.createReadStream("c.zip").pipe(unzip.Parse()).on("entry", (entry) => {
  const fileName = path.normalize(entry.path);
  if (!fileName.startsWith(".")) {
    entry.pipe(fs.createWriteStream(fileName)); // SAFE: no leading ../ after normalize
  }
});
