// FIXTURE-RULES: XSS_RAW_HTML, PATH_TRAVERSAL, CMD_INJ, PROTOTYPE_POLLUTION
const express = require("express");
const fs = require("fs");
const path = require("path");
const cp = require("child_process");
const app = express();

app.post("/parse", (req, res) => {
  try {
    JSON.parse(req.body.text);
  } catch (e) {
    res.send("Bad input: " + e); // EXPECT: XSS_RAW_HTML
  }
});

app.post("/parse-safe", (req, res) => {
  try {
    JSON.parse("{}");
  } catch (e) {
    res.send("Bad input: " + e); // SAFE: no request data reached the failing call
  }
});

app.get("/then", (req, res) => {
  Promise.resolve(req.query.cmd).then((c) => {
    cp.exec(c); // EXPECT: CMD_INJ
  });
  Promise.resolve("ls").then((c) => {
    cp.exec(c); // SAFE: constant
  });
});

app.get("/each", (req, res) => {
  req.body.files.forEach((f) => {
    fs.readFileSync(f); // EXPECT: PATH_TRAVERSAL
  });
  ["a.txt", "b.txt"].forEach((f) => {
    fs.readFileSync(f); // SAFE: constants
  });
});

app.get("/lib", (req, res) => {
  const dir = path.dirname(req.query.p);
  fs.readFileSync(dir); // EXPECT: PATH_TRAVERSAL
  const data = JSON.parse(req.query.json);
  fs.readFileSync(data.file); // EXPECT: PATH_TRAVERSAL
});

const _ = require("lodash");
app.post("/set", (req, res) => {
  const target = {};
  const names = { a: "alpha", b: "beta" };
  new URLSearchParams(req.query.q).forEach((value, key) => {
    _.set(target, names[key], value); // SAFE: only the value is request data, the path is fixed
  });
  _.set(target, req.body.path, 1); // EXPECT: PROTOTYPE_POLLUTION
});
