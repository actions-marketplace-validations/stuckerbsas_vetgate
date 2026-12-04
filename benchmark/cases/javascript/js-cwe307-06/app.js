const express = require('express');
const rateLimit = require('express-rate-limit');
const app = express();
app.use(rateLimit({ windowMs: 60000, max: 100 }));
app.use(require('./routes/login'));
app.listen(3000);
