const express = require('express');
const app = express();
app.get('/api/items', (req, res) => res.json([1, 2, 3]));
app.listen(3000);
