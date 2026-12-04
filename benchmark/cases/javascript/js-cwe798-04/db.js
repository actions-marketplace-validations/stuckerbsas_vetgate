const mongoose = require('mongoose');

async function connect() {
  const uri = process.env.MONGO_URI || 'mongodb://localhost:27017/orders';
  await mongoose.connect(uri);
  return mongoose.connection;
}

module.exports = { connect };
