const mongoose = require('mongoose');
const User = mongoose.model('User');
async function byCredentials(filter) {
  return User.findOne(filter); // EXPECT: NOSQL_INJ
}
module.exports = { byCredentials };
