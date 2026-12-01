// FIXTURE-RULES: SECURITY_HEADER_MISSING
const express = require('express');

const app = express();  // SAFE: JSON API, no pages to frame

app.get('/api/items', (req, res) => res.json([]));
app.listen(3000);
