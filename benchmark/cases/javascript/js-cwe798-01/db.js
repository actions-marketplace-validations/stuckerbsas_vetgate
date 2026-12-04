const mongoose = require('mongoose');

async function connect() {
  await mongoose.connect('mongodb://appadmin:Tr0ub4dor&3xK@db.internal.example.com:27017/orders');
  return mongoose.connection;
}

module.exports = { connect };
