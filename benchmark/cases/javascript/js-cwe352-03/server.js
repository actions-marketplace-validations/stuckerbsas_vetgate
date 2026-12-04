const express = require('express');
const session = require('express-session');
const csrf = require('csurf');
const app = express();
app.use(session({ secret: 'k', resave: false, saveUninitialized: false }));
app.use(csrf());
app.post('/transfer', (req, res) => { res.redirect('/done'); });
