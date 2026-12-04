const session = require('express-session');
module.exports = (app) => app.use(session({
  secret: 's',
  cookie: { secure: true, httpOnly: true, maxAge: 1000 * 60 * 60 * 24 * 400 }
}));
