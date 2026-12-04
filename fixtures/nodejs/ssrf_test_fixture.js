// FIXTURE-RULES: SSRF
const http = require("http");
const url = require("url");
const request = require("request");
const axios = require("axios");
const { JSDOM } = require("jsdom");

http.createServer(async (req, res) => {
  const target = url.parse(req.url, true).query.target;
  request(target); // EXPECT: SSRF
  const options = {};
  options.url = target;
  request(options); // EXPECT: SSRF
  JSDOM.fromURL(target); // EXPECT: SSRF
  await axios.get(new URL("/health", target).toString()); // EXPECT: SSRF
  await axios.get(new URL(target, "https://api.example.com").href); // EXPECT: SSRF
  await axios.get(new URL(target, "https://api.example.com").pathname); // SAFE: path only, relative to this host
  await axios.get(new URL(req.url, "http://localhost").href); // SAFE: this server's own path
  const fixed = { url: "https://api.example.com/status" };
  request(fixed); // SAFE: constant URL
  await axios.get("https://api.example.com/items/" + encodeURIComponent(target)); // SAFE: fixed host
  res.end("ok");
}).listen(8080);

async function render(page, req) {
  await page.goto(req.query.next); // EXPECT: SSRF
}
module.exports = { render };

const WebSocket = require("ws");
http.createServer(function (req, res) {
  const target = url.parse(req.url, true).query.target;
  new WebSocket(target); // EXPECT: SSRF
  new WebSocket("wss://api.example.com/feed"); // SAFE: fixed endpoint
  new WebSocket("wss://api.example.com/" + target); // SAFE: host is fixed
  res.end();
});
