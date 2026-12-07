exports.orderById = (id) => ({ text: 'SELECT * FROM orders WHERE id = $1', values: [id] });
