const express = require('express');
const { Sequelize } = require('sequelize');
const sequelize = new Sequelize(process.env.DB_URL);
const app = express();

app.delete('/users/:id/sessions', async (req, res) => {
  await sequelize.query(`DELETE FROM sessions WHERE user_id = ${req.params.id}`);
  res.sendStatus(204);
});

app.listen(3000);
