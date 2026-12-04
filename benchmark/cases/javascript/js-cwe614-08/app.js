const express = require('express');
const session = require('express-session');
const app = express();
app.use(session({
  secret: process.env.SECRET,
  cookie: { secure: false, httpOnly: true }
}));
app.listen(3000);
