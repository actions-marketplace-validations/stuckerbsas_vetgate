const router = require('express').Router();
const { lookup } = require('../services');
router.get('/orders', async (req, res) => res.json(await lookup(req.query.id)));
module.exports = router;
