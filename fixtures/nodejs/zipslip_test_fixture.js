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

const AdmZip = require("adm-zip");

function extractUnchecked(zipFile, destDir) {
  const zip = new AdmZip(zipFile);
  zip.getEntries().forEach((entry) => {
    const rel = entry.entryName.replace(/^pkg\//, "");
    const full = path.join(destDir, rel);
    fs.mkdirSync(path.dirname(full), { recursive: true }); // EXPECT: PATH_TRAVERSAL
    fs.writeFileSync(full, entry.getData()); // SAFE: same entry flow, reported once on the first sink
    fs.chmodSync(full, 0o644); // SAFE: same entry flow, reported once on the first sink
  });
}

function extractSecond(zipFile, destDir) {
  const zip = new AdmZip(zipFile);
  zip.getEntries().forEach((entry) => {
    const full = path.join(destDir, entry.entryName);
    fs.writeFileSync(full, entry.getData()); // EXPECT: PATH_TRAVERSAL
  });
}

function extractChecked(zipFile, destDir) {
  const zip = new AdmZip(zipFile);
  const root = path.resolve(destDir);
  zip.getEntries().forEach((entry) => {
    const full = path.resolve(root, entry.entryName);
    if (!full.startsWith(root + path.sep)) {
      throw new Error("zip slip");
    }
    fs.mkdirSync(path.dirname(full), { recursive: true }); // SAFE: containment check above
    fs.writeFileSync(full, entry.getData()); // SAFE: containment check above
  });
}
