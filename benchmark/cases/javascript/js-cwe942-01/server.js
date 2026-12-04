const express = require('express');
const cors = require('cors');
const app = express();

app.use(cors({ origin: true, credentials: true }));

app.get('/me', (req, res) => res.json({ id: 1 }));
app.listen(3000);
