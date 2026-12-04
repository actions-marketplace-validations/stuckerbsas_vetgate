// FIXTURE-RULES: XSS_RAW_HTML, OPEN_REDIRECT
const express = require("express");
const DOMPurify = require("dompurify");
const app = express();

// ---------------- paste / drag-drop content as a markup source (client side)
function onPaste(e) {
  const html = e.clipboardData.getData("text/html");
  document.getElementById("editor").innerHTML = html; // EXPECT: XSS_RAW_HTML
  document.getElementById("editor").innerHTML = DOMPurify.sanitize(e.clipboardData.getData("text/html"));
  const plain = e.clipboardData.getData("text/plain");
  document.getElementById("editor").textContent = plain;
  $("#editor").html(e.clipboardData.getData("Text")); // plain-text paste: not treated as markup
}

function onDrop(e) {
  const dropped = e.dataTransfer.getData("text/html");
  $("#target").html(dropped); // EXPECT: XSS_RAW_HTML
  $("#target").text(dropped);
}

// pasted content is not URL data: no redirect, no request sinks
function pasteIsNotARedirect(e) {
  const where = e.clipboardData.getData("text/plain");
  window.location.href = where;
  fetch(where);
}

// ---------------- URL data into jQuery / range / $sce sinks
function fromUrl() {
  const q = new URLSearchParams(location.search).get("q");
  $("#out").html(q); // EXPECT: XSS_RAW_HTML
  $("#list").append(q); // EXPECT: XSS_RAW_HTML
  const frag = document.createRange().createContextualFragment(q); // EXPECT: XSS_RAW_HTML
  $("#out").html(DOMPurify.sanitize(q));
  $("#out").text(q);
  $("#out").html("<b>static</b>");
  const appMarkup = "<i>x</i>";
  $("#out").html(appMarkup);
  $("<div>" + q + "</div>"); // EXPECT: XSS_RAW_HTML
  $("<div>static</div>");
  $("#" + 5);
}

// the page's own URL is not a source by itself
function ownUrl() {
  window.location = window.location.toString().split("?")[0] + "?x=1";
  $(window.location);
}

// ---------------- Response / props objects
app.get("/page", async (req, res) => {
  const html = new Response(req.query.name, { headers: { "Content-Type": "text/html" } }); // EXPECT: XSS_RAW_HTML
  const json = new Response(req.query.name, { headers: { "Content-Type": "application/json" } });
  const fixed = new Response("<p>ok</p>", { headers: { "Content-Type": "text/html" } });
  return html;
});

app.get("/text", (req, res) => {
  res.send("Hello " + req.query.name); // EXPECT: XSS_RAW_HTML
  res.send("Hello " + encodeURIComponent(req.query.name));
  res.send("Hello");
});

app.get("/json-text", (req, res) => {
  res.writeHead(200, { "Content-Type": "application/json" });
  res.send("Hello " + req.query.name);
});

function props(req) {
  const bad = { dangerouslySetInnerHTML: { __html: req.query.bio } }; // EXPECT: XSS_RAW_HTML
  const ok = { dangerouslySetInnerHTML: { __html: DOMPurify.sanitize(req.query.bio) } };
  const fixed = { dangerouslySetInnerHTML: { __html: "<b>x</b>" } };
  return [bad, ok, fixed];
}
