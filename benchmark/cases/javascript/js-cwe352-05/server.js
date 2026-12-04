const express = require('express');
const session = require('express-session');
const app = express();
app.use(session({ secret: 'k', cookie: { sameSite: 'lax', secure: true, httpOnly: true } }));
app.post('/transfer', (req, res) => { res.redirect('/done'); });
