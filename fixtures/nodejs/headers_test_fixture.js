// FIXTURE-RULES: SECURITY_HEADER_DISABLED
const express = require('express');
const helmet = require('helmet');

const app = express();

app.use(helmet({ frameguard: false })); // EXPECT: SECURITY_HEADER_DISABLED
app.use(helmet({ hsts: false, noSniff: true })); // EXPECT: SECURITY_HEADER_DISABLED
app.use(helmet({ contentSecurityPolicy: false })); // SAFE: usually a custom CSP middleware
app.use(helmet({ hsts: process.env.NODE_ENV === 'production' ? undefined : false })); // SAFE: dev switch
app.use(helmet({ frameguard: { action: 'deny' }, hsts: { maxAge: 31536000 } }));
app.use(helmet());

app.get('/embed', (req, res) => {
  res.setHeader('X-Frame-Options', 'ALLOWALL'); // EXPECT: SECURITY_HEADER_DISABLED
  res.removeHeader('X-Frame-Options'); // EXPECT: SECURITY_HEADER_DISABLED
  res.setHeader('X-Frame-Options', 'SAMEORIGIN');
  res.removeHeader('X-Powered-By');
  res.send('ok');
});
