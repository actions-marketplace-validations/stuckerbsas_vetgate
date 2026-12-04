// FIXTURE-RULES: XSS_RAW_HTML, OPEN_REDIRECT, SSRF
const express = require("express");
const axios = require("axios");
const app = express();

app.get("/t1", (req, res) => {
  if (req.query.plain) {
    res.set("Content-Type", "text/plain");
    res.send("Hello " + req.query.name); // SAFE: plain text on this branch
  } else {
    res.send("Hello " + req.query.name); // EXPECT: XSS_RAW_HTML
  }
});

app.get("/t2", (req, res) => {
  res.setHeader("Content-Type", "application/json");
  res.send("Hello " + req.query.name); // SAFE: JSON for the whole handler
});

app.get("/t3", (req, res) => {
  res.send("Hello " + req.query.name); // EXPECT: XSS_RAW_HTML
  res.setHeader("Content-Type", "text/plain");
});

app.get("/r1", (req, res) => {
  const next = req.query.next;
  if (next.startsWith("/")) {
    res.redirect(next); // SAFE: checked on this branch
    return;
  }
  res.redirect(next); // EXPECT: OPEN_REDIRECT
});

app.get("/r2", (req, res) => {
  const next = req.query.next;
  if (!next.startsWith("/")) {
    return res.sendStatus(400);
  }
  res.redirect(next); // SAFE: early exit
});

app.get("/s1", async (req, res) => {
  const target = req.query.target;
  const a = await axios.get(target); // EXPECT: SSRF
  if (target.startsWith("https://api.example.com/")) {
    res.json((await axios.get(target)).data); // SAFE: inside the check
  }
  res.json(a.data);
});

app.get("/r3", (req, res) => {
  const next = req.query.next;
  if (next.startsWith("//") || next.startsWith("http")) {
    return res.sendStatus(400); // rejecting branch
  }
  res.redirect(next); // SAFE: absolute and protocol-relative targets rejected
});

app.get("/t4", (req, res) => {
  res.status(200).set("Content-Type", "application/json").send("Hello " + req.query.name); // SAFE: JSON in the same chain
});

const utilFmt = require("util");
app.get("/fmt", (req, res) => {
  const who = req.query.who;
  res.send(utilFmt.format("<div>%s</div>", who)); // EXPECT: XSS_RAW_HTML
  res.send(utilFmt.format("hello %s", who)); // SAFE: no markup in the template
  res.send(utilFmt.format("<div>%s</div>", "fixed")); // SAFE: constant argument
});
