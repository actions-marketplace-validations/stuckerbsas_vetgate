// FIXTURE-RULES: CSRF_MISSING
const express = require('express');
const cookieSession = require('cookie-session');

const app = express();
app.use(cookieSession({ name: 'sid', keys: [process.env.KEY], sameSite: 'strict' }));

app.post('/profile', (req, res) => {  // SAFE: SameSite=Strict session cookie
  req.session.name = req.body.name;
  res.sendStatus(204);
});
