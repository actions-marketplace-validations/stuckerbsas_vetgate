const express = require('express');
const Customer = require('./models/customer');
const app = express();

app.get('/customers/export', async (req, res) => {
  const all = await Customer.findAll();
  res.setHeader('Content-Disposition', 'attachment; filename=customers.csv');
  res.send(all.map((c) => c.email).join('\n'));
});

app.listen(3000);
