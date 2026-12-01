// FIXTURE-RULES: SECURITY_HEADER_MISSING
const express = require('express');
const https = require('https');
const fs = require('fs');

const app = express(); // EXPECT: SECURITY_HEADER_MISSING
app.set('view engine', 'ejs');
app.use(express.static('public'));

app.get('/', (req, res) => res.render('index'));

https.createServer({ key: fs.readFileSync('k.pem'), cert: fs.readFileSync('c.pem') }, app).listen(443); // EXPECT: SECURITY_HEADER_MISSING
