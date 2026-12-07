const express = require('express');
const { tenantContext } = require('../mw/tenant');
const jobs = require('../db/jobs');
const app = express();
app.use(tenantContext);
app.get('/jobs', async (req, res) => {
  res.json(await jobs.pending(req));
});
module.exports = app;
