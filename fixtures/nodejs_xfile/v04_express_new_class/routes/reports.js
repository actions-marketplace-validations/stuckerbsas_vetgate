const router = require('express').Router();
const ReportService = require('../services/ReportService');
const reports = new ReportService();
router.get('/reports', async (req, res) => {
  res.json(await reports.forCustomer(req.query.customer));
});
module.exports = router;
