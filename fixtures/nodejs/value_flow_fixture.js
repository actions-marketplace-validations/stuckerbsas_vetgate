// FIXTURE-RULES: XXE, JWT_VALIDATION_DISABLED, HARDCODED_SECRET, INSECURE_RANDOM, EXCEPTION_DETAILS_IN_RESPONSE, MASS_ASSIGNMENT_ROLE
// Value flow inside one file: options built in steps, keys held in fields, random values built by helpers, error objects.
const express = require('express');
const jwt = require('jsonwebtoken');
const libxml = require('libxmljs');

const app = express();

function xmlOptions(strict) {
  const o = { nonet: true };
  o.noent = !strict;
  return o;
}

app.post('/xml', (req, res) => {
  const opts = { nonet: true };
  opts.noent = true;
  res.send(libxml.parseXml(req.body.xml, opts).toString()); // EXPECT: XXE
});

app.post('/xml-safe', (req, res) => {
  const opts = { nonet: true };
  opts.noent = true;
  opts.noent = false;
  res.send(libxml.parseXml(req.body.xml, opts).toString());
});

app.post('/verify', (req, res) => {
  const options = { algorithms: ['HS256'] };
  options.ignoreExpiration = true;
  res.json(jwt.verify(req.body.token, process.env.JWT_KEY, options)); // EXPECT: JWT_VALIDATION_DISABLED
});

app.post('/verify-safe', (req, res) => {
  const options = { algorithms: ['HS256'] };
  options.ignoreExpiration = false;
  res.json(jwt.verify(req.body.token, process.env.JWT_KEY, options));
});

class Signer {
  constructor() {
    this.cfg = { secret: 'hunter2-prod-signing-key' };
  }
  make(id) {
    return jwt.sign({ id }, this.cfg.secret); // EXPECT: HARDCODED_SECRET
  }
}

class SignerSafe {
  constructor() {
    this.cfg = { secret: process.env.SIGNING_KEY };
  }
  make(id) {
    return jwt.sign({ id }, this.cfg.secret);
  }
}

function pick(chars, n) {
  let out = '';
  for (let i = 0; i < n; i++) {
    out += chars[Math.floor(Math.random() * chars.length)]; // EXPECT: INSECURE_RANDOM
  }
  return out;
}

app.post('/invite', (req, res) => {
  const inviteCode = pick('ABCDEFGHJKLMNPQRSTUVWXYZ23456789', 8);
  res.json({ inviteCode });
});

app.post('/layout-safe', (req, res) => {
  const columnWidth = Math.floor(Math.random() * 40);
  res.json({ columnWidth });
});

function describe(err) {
  const view = { status: 500 };
  view.trace = err.stack;
  return view;
}

app.get('/boom', async (req, res) => {
  try {
    throw new Error('x');
  } catch (err) {
    res.status(500).json({ error: describe(err) }); // EXPECT: EXCEPTION_DETAILS_IN_RESPONSE
  }
});

app.get('/boom-safe', async (req, res) => {
  try {
    throw new Error('x');
  } catch (err) {
    console.error(err);
    res.status(500).json({ error: { status: 500, message: 'internal error' } });
  }
});
