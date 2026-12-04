const express = require('express');
const app = express();

app.get('/login/done', (req, res) => {
  res.redirect(req.query.next);
});

app.listen(3000);
