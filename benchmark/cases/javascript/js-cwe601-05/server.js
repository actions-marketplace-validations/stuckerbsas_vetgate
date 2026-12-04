const express = require('express');
const app = express();

app.get('/login/done', (req, res) => {
  res.redirect('/dashboard');
});

app.listen(3000);
