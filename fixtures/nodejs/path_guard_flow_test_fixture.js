// FIXTURE-RULES: PATH_TRAVERSAL
const express = require("express");
const fs = require("fs");
const path = require("path");
const app = express();
const ROOT = "/srv/files";

app.get("/a", (req, res) => {
  const p = req.query.p;
  if (p.startsWith(ROOT)) {
    res.write(fs.readFileSync(p)); // EXPECT: PATH_TRAVERSAL (prefix test on an unresolved string, no separator)
  }
  res.write(fs.readFileSync(p)); // EXPECT: PATH_TRAVERSAL
});

app.get("/b", (req, res) => {
  const p = req.query.p;
  if (!p.startsWith(ROOT)) {
    return res.sendStatus(400);
  }
  res.write(fs.readFileSync(p)); // EXPECT: PATH_TRAVERSAL (prefix test on an unresolved string, no separator)
});

app.get("/c", (req, res) => {
  const p = req.query.p;
  if (!p.startsWith(ROOT)) {
    res.write(fs.readFileSync(p)); // EXPECT: PATH_TRAVERSAL
  }
});

app.get("/d", (req, res) => {
  const p = req.query.p;
  res.write(fs.readFileSync(p)); // EXPECT: PATH_TRAVERSAL
  if (p.startsWith(ROOT)) {
    res.send("ok");
  }
});

app.get("/e", (req, res) => {
  const p = path.resolve(ROOT, req.query.p);
  if (!p.startsWith(ROOT + path.sep)) {
    throw new Error("outside root");
  }
  res.write(fs.readFileSync(p)); // SAFE: resolved, checked, early throw
});

app.get("/f", (req, res) => {
  const p = path.normalize(req.query.p);
  res.write(fs.readFileSync(p)); // EXPECT: PATH_TRAVERSAL
  if (p.startsWith(ROOT)) {
    console.log("late check");
  }
  res.write(fs.readFileSync(p)); // EXPECT: PATH_TRAVERSAL
});

app.get("/g", (req, res) => {
  const p = req.query.p;
  res.write(fs.readFileSync(ROOT + "/" + p.replace(/^(\.\.[\/\])+/, ""))); // EXPECT: PATH_TRAVERSAL
  res.write(fs.readFileSync(ROOT + "/" + path.normalize(p).replace(/^(\.\.[\/\])+/, ""))); // SAFE: normalized first
  res.write(fs.readFileSync(path.join(ROOT, p.replace(/\.\./g, "")))); // SAFE: dots stripped, joined under a root
});

app.get("/h", (req, res) => {
  const p = req.query.p;
  if (p.startsWith("/") || p.includes("..")) {
    return res.sendStatus(400); // rejecting branch: never touches the value
  }
  res.write(fs.readFileSync(path.join(ROOT, p))); // SAFE: absolute paths and .. rejected above
});
