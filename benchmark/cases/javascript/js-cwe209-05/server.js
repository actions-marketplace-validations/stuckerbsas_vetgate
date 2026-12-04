const express = require('express');
const logger = require('./logger');
const app = express();

app.get('/data', async (req, res) => {
  try {
    res.json(await loadData());
  } catch (err) {
    logger.error({ err }, 'data load failed');
    res.status(500).json({ error: 'Internal server error' });
  }
});

app.listen(3000);
