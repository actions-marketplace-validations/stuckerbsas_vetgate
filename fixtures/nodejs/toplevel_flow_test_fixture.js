// FIXTURE-RULES: XSS_RAW_HTML, CMD_INJ, PATH_TRAVERSAL
const cp = require("child_process");
const fs = require("fs");
const express = require("express");
const app = express();

// module-level (script) code
function showName(name) {
  $("#greeting").html(name); // EXPECT: XSS_RAW_HTML
}
showName(document.location.search);

function currentQuery() {
  return document.location.search;
}
$("#q").html(currentQuery()); // EXPECT: XSS_RAW_HTML

const hash = window.location.hash;
$("#h").html(hash); // EXPECT: XSS_RAW_HTML
$("#t").text(hash); // SAFE: text(), not markup
$("#c").html("<b>constant</b>"); // SAFE

function fixedTitle() {
  return "Welcome";
}
$("#title").html(fixedTitle()); // SAFE: constant return

function pickCommand(req) {
  return req.query.cmd;
}
app.get("/run", (req, res) => {
  cp.exec(pickCommand(req)); // EXPECT: CMD_INJ
  cp.exec(fixedTitle()); // SAFE
  res.end();
});

function uploadedFiles(ctx) {
  return ctx.request.files;
}
app.use(async (ctx) => {
  const files = uploadedFiles(ctx);
  files.forEach((f) => fs.unlinkSync(f.filepath)); // SAFE: server-generated temp path
  files.forEach((f) => fs.unlinkSync(f.originalFilename)); // EXPECT: PATH_TRAVERSAL
});
