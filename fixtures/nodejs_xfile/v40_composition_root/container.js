const { createOrders } = require('./services/orders');
const pool = require('./db');
exports.orders = createOrders(pool);
