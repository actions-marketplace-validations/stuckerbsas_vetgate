// FIXTURE-RULES: CSRF_MISSING
const express = require('express');
const session = require('express-session');

const app = express();
app.use(express.urlencoded({ extended: false }));
app.use(session({ secret: process.env.SESSION_SECRET, resave: false, saveUninitialized: false }));

app.get('/profile', (req, res) => res.json({ user: req.session.user }));

app.post('/profile', (req, res) => { // EXPECT: CSRF_MISSING
  req.session.user.name = req.body.name;
  res.redirect('/profile');
});

app.post('/profile/email', (req, res) => {  // same file: one finding only
  req.session.user.email = req.body.email;
  res.redirect('/profile');
});
