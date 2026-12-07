// FIXTURE-RULES: PATH_TRAVERSAL
// FIXTURE-MIN-SEVERITY: medium
// A file name checked against the values of a constant map (early exit) is safe; without the check the same read is reported.
const fs = require("fs");
const path = require("path");
const express = require("express");
const router = express.Router();
const GUIDES = { one: "one.md", two: "two.md" };
router.get("/guides/:file", (req, res) => {
  const file = req.params.file;
  if (!Object.values(GUIDES).includes(file)) {
    return res.sendStatus(404);
  }
  const full = path.join(__dirname, "guides", file);
  fs.readFile(full, "utf8", (err, md) => res.send(md));
});
router.get("/open/:file", (req, res) => {
  const file = req.params.file;
  const full = path.join(__dirname, "guides", file);
  fs.readFile(full, "utf8", (err, md) => res.send(md)); // EXPECT: PATH_TRAVERSAL
});
