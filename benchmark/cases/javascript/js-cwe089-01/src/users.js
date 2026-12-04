const express = require('express');
const { Pool } = require('pg');
const pool = new Pool();
const app = express();

app.get('/users', async (req, res) => {
  const { rows } = await pool.query("SELECT id, email FROM users WHERE name = '" + req.query.name + "'");
  res.json(rows);
});

app.listen(3000);
