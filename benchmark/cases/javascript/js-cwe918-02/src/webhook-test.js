const express = require('express');
const axios = require('axios');
const app = express();
app.use(express.json());

app.post('/integrations/ping', async (req, res) => {
  const resp = await axios.get(`${req.body.host}/api/status`, { timeout: 3000 });
  res.json({ status: resp.status });
});

app.listen(3000);
