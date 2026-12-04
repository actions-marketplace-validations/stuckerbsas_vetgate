// FIXTURE-RULES: PATH_TRAVERSAL
const fs = require("fs");
const http = require("http");
const url = require("url");

http.createServer((req, res) => {
  const file = url.parse(req.url, true).query.file;
  res.write(fs.readFileSync(file)); // EXPECT: PATH_TRAVERSAL
  res.write(fs.readFileSync(file.replace(/\.\./g, ""))); // SAFE: dots stripped
  res.end();
}).listen(8080);

http.createServer((req, res) => {
  let name = url.parse(req.url, true).query.name;
  name = name.replace(/[..]/g, "");
  res.end(fs.readFileSync(name)); // SAFE: dots stripped before use
}).listen(8081);
