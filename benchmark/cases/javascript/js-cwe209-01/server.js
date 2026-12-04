const express = require('express');
const app = express();

app.get('/data', async (req, res) => {
  try {
    res.json(await loadData());
  } catch (err) {
    res.status(500).send(err.stack);
  }
});

app.listen(3000);
