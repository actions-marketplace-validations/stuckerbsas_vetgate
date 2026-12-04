const express = require('express');
const session = require('express-session');
const app = express();
app.use(session({ secret: 'k', resave: false, saveUninitialized: false }));
app.post('/transfer', (req, res) => {
  bank.move(req.session.user, req.body.to, req.body.amount);
  res.redirect('/done');
});
app.listen(3000);
