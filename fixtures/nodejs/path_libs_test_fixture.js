// FIXTURE-RULES: PATH_TRAVERSAL
const express = require("express");
const fs = require("fs-extra");
const rimraf = require("rimraf");
const mkdirp = require("mkdirp");
const app = express();

app.post("/workspace", async (req, res) => {
  const dir = req.body.dir;
  rimraf.sync(dir); // EXPECT: PATH_TRAVERSAL
  await mkdirp(dir); // EXPECT: PATH_TRAVERSAL
  await fs.emptyDir(dir); // EXPECT: PATH_TRAVERSAL
  await fs.outputJson(dir, { ok: true }); // EXPECT: PATH_TRAVERSAL
  const plugin = require(req.query.plugin); // EXPECT: PATH_TRAVERSAL
  await page.pdf({ path: req.query.out }); // EXPECT: PATH_TRAVERSAL
  rimraf.sync("/tmp/build"); // SAFE: constant
  await mkdirp(require("path").join("/data", require("path").basename(dir))); // SAFE: basename
  res.json({ plugin });
});
