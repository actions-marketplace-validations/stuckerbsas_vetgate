const { Strategy } = require('passport-local');
const bcrypt = require('bcrypt');

module.exports = new Strategy({ usernameField: 'email' }, async (email, password, done) => {
  const user = await db.users.byEmail(email);
  if (!user) return done(null, false);
  const ok = await bcrypt.compare(password, user.hash);
  return done(null, ok ? user : false);
});
