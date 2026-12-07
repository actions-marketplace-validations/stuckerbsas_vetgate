const router = require('express').Router();
const { show } = require('../controllers/orders');
router.get('/orders', show);
module.exports = router;
