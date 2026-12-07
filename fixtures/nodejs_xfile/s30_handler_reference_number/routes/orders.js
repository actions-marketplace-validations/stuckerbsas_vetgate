const router = require('express').Router();
const orderController = require('../controllers/orderController');
router.get('/orders', orderController.show);
module.exports = router;
