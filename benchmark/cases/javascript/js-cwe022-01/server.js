const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();

app.get('/download', (req, res) => {
  const data = fs.readFileSync(path.join(__dirname, 'uploads', req.query.file));
  res.send(data);
});

app.listen(3000);
