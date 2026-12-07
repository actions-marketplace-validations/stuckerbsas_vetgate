module.exports = function createOrders(db) {
  return {
    lookup(id) {
      return db.query('SELECT * FROM orders WHERE id = $1', [id]);
    },
  };
};
