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

const util = require("util");
const cp = require("child_process");
const open = require("open");
const resolveMod = require("resolve");

app.get("/more", async (req, res) => {
  const p = req.query.p;
  await util.promisify(fs.readFile)(p); // EXPECT: PATH_TRAVERSAL
  open(p); // EXPECT: PATH_TRAVERSAL
  resolveMod.sync(p); // EXPECT: PATH_TRAVERSAL
  cp.execSync("make", { cwd: p }); // EXPECT: PATH_TRAVERSAL
  await util.promisify(fs.readFile)("/etc/hostname"); // SAFE: constant
  open("https://example.com"); // SAFE: constant
  cp.execSync("make", { cwd: "/srv/build" }); // SAFE: constant
  res.end();
});

const execa2 = require("execa");
app.post("/upload", async (req, res) => {
  const dest = req.query.dest;
  req.files.photo.mv(dest); // EXPECT: PATH_TRAVERSAL
  req.files.photo.mv("/srv/uploads/photo.png"); // SAFE: fixed destination
  await execa2("cat", { inputFile: dest }); // EXPECT: PATH_TRAVERSAL
  await execa2("cat", { inputFile: "/etc/hostname" }); // SAFE
  await execa2("echo", ["x"]).pipeStdout(dest); // EXPECT: PATH_TRAVERSAL
  res.end();
});
