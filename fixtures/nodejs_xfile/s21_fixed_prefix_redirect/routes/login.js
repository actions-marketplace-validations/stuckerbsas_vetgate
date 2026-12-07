const router = require('express').Router();
const { sendBack } = require('../lib/nav');
router.get('/back', (req, res) => sendBack(res, req.query.to));
module.exports = router;
