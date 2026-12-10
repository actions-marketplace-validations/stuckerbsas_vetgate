// FIXTURE-RULES: ASYNC_NO_TRY_CATCH
// Express 4 with no async error wrapper: a rejected await never reaches the error middleware.
const express = require("express");
const router = express.Router();

router.post("/invoices", async (req, res) => { // EXPECT: ASYNC_NO_TRY_CATCH
  const invoice = await billing.create(req.body);
  res.status(201).json(invoice);
});

// SAFE: local try/catch forwards to next(err)
router.get("/invoices/:id", async (req, res, next) => {
  try {
    res.json(await billing.find(req.params.id));
  } catch (err) {
    next(err);
  }
});

// SAFE: no await, nothing to reject inside the handler
router.get("/health", async (req, res) => {
  res.send("ok");
});

module.exports = router;
