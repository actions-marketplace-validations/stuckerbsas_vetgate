const express = require('express');
const cors = require('cors');
const app = express();

app.use(cors({ origin: ['https://app.example.com', 'https://admin.example.com'], credentials: true }));

app.get('/me', (req, res) => res.json({ id: 1 }));
app.listen(3000);
