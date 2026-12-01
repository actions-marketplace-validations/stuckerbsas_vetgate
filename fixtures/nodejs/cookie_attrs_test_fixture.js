// FIXTURE-RULES: INSECURE_COOKIE
const express = require('express');
const session = require('express-session');
const cookieSession = require('cookie-session');

const app = express();

app.use(session({
  secret: process.env.SESSION_SECRET,
  cookie: {
    secure: true,
    httpOnly: true,
    sameSite: 'none', // EXPECT: INSECURE_COOKIE
    maxAge: 1000 * 60 * 60 * 24 * 365, // EXPECT: INSECURE_COOKIE
  },
}));

app.use(cookieSession({
  name: 'sid',
  keys: [process.env.KEY],
  domain: '.example.com', // EXPECT: INSECURE_COOKIE
  sameSite: 'lax',
  maxAge: 1000 * 60 * 60 * 8,
}));

app.get('/login', (req, res) => {
  res.cookie('session_token', 'abc', { httpOnly: true, secure: true, sameSite: 'none' }); // EXPECT: INSECURE_COOKIE
  res.cookie('widget_theme', 'dark', { secure: true, sameSite: 'none' });
  res.cookie('remember_token', 'abc', { httpOnly: true, secure: true, maxAge: 1000 * 60 * 60 * 24 * 365 });
  res.cookie('lang', 'es', { maxAge: 1000 * 60 * 60 * 24 * 365 });
  res.cookie('auth', 'abc', { httpOnly: true, secure: true, sameSite: 'strict', maxAge: 1000 * 60 * 60 });
  res.send('ok');
});
