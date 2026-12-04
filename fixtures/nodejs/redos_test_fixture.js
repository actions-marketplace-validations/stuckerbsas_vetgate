// FIXTURE-RULES: REDOS, REGEX_INJECTION
const express = require("express");
const app = express();

const EMAIL_RE = /^([a-zA-Z0-9]+\s?)+$/;          // nested quantifier, but only dangerous on attacker data
const NAME_RE = /^(\w+\s?)*$/;
const SAFE_VERSION_RE = /^(\d+\.)+\d+$/;           // mandatory disjoint separator: linear
const SAFE_SLUG_RE = /^[a-z0-9]+(?:-[a-z0-9]+)*$/;
const DOTS_RE = /^.*.*x/;                          // quadratic only

// ---------------- vulnerable regex on request data
app.get("/user", (req, res) => {
  const ok = EMAIL_RE.test(req.query.name); // EXPECT: REDOS
  res.json({ ok });
});

app.post("/signup", (req, res) => {
  const name = req.body.name;
  if (!name.match(NAME_RE)) { // EXPECT: REDOS
    return res.status(400).end();
  }
  const quoted = /^"(?:[^"\\]+|\\.)*"$/.test(req.body.text); // EXPECT: REDOS
  const viaCtor = new RegExp("^(a|aa)+$").test(req.query.code); // EXPECT: REDOS
  res.json({ quoted, viaCtor });
});

app.get("/quad", (req, res) => {
  res.json(DOTS_RE.test(req.query.q)); // EXPECT: REDOS
});

app.get("/trim", (req, res) => {
  const t = req.query.t.replace(/\s+$/, ""); // EXPECT: REDOS
  const parts = req.query.list.split(/ *, */); // EXPECT: REDOS
  const ext = req.query.f.replace(/^.*\./, ""); // SAFE: anchored at the start
  const words = req.query.w.split(/\s+/); // SAFE: nothing after the repeat can fail
  res.json({ t, parts, ext, words });
});

// ---------------- safe
app.get("/safe", (req, res) => {
  const a = SAFE_VERSION_RE.test(req.query.v);
  const b = SAFE_SLUG_RE.test(req.query.slug);
  const c = EMAIL_RE.test("constant text"); // vulnerable pattern, constant subject: silent
  const d = "a b c".match(NAME_RE);
  res.json({ a, b, c, d });
});

// ---------------- unknown subject: parameter of a helper
function isValidName(input) {
  return NAME_RE.test(input); // EXPECT: REDOS
}

function localOnly() {
  const text = "x".repeat(10);
  return NAME_RE.test(text); // local value, not a parameter: silent
}

// ---------------- regex built from request data
app.get("/search", (req, res) => {
  const re = RegExp(req.query.q); // EXPECT: REGEX_INJECTION
  const ok = new RegExp(escapeRegExp(req.query.q));
  res.json(re.test("abc") && ok.test("abc"));
});
