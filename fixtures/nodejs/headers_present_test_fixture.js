// FIXTURE-RULES: SECURITY_HEADER_MISSING
const express = require('express');
const https = require('https');
const helmet = require('helmet');
const fs = require('fs');

const app = express();
app.use(helmet()); // SAFE: sets X-Frame-Options and HSTS
app.set('view engine', 'ejs');
app.get('/', (req, res) => res.render('index'));

https.createServer({ key: fs.readFileSync('k.pem'), cert: fs.readFileSync('c.pem') }, app).listen(443);
