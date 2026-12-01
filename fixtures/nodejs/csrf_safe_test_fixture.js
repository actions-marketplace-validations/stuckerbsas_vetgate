// FIXTURE-RULES: CSRF_MISSING
const express = require('express');
const session = require('express-session');
const csrf = require('csrf-csrf');

const app = express();
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));
app.use(csrf.doubleCsrf({ getSecret: () => 's' }).doubleCsrfProtection);

app.post('/profile', (req, res) => {  // SAFE: csrf middleware in the file
  req.session.user.name = req.body.name;
  res.redirect('/profile');
});
