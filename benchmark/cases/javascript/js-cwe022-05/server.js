const express = require('express');
const fs = require('fs');
const path = require('path');
const app = express();

app.get('/download', (req, res) => {
  const name = path.basename(String(req.query.file));
  const data = fs.readFileSync(path.join(__dirname, 'uploads', name));
  res.send(data);
});

app.listen(3000);
