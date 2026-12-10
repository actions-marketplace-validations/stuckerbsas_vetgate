// FIXTURE-RULES: ASYNC_NO_TRY_CATCH
// express-async-errors forwards a rejected async handler to the error middleware: routes stay quiet.
// (The same setup in another file, or "express": "^5" in package.json, is found by the project walk.)
require("express-async-errors");
const express = require("express");
const app = express();

app.get("/orders/:id", async (req, res) => {
  const order = await db.orders.findById(req.params.id);
  res.json(order);
});

app.post("/orders", async (req, res) => {
  const created = await db.orders.create(req.body);
  res.status(201).json(created);
});

app.use((err, req, res, next) => {
  res.status(500).json({ error: "internal" });
});
