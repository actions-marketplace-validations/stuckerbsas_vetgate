const router = require('express').Router();
const { show } = require('../controllers/orders');
const wrap = (fn) => (req, res, next) => fn(req, res).catch(next);
router.get('/orders', wrap(show));
module.exports = router;
