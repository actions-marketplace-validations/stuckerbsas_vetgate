const session = require('express-session');
module.exports = (app) => app.use(session({
  secret: 's',
  cookie: { secure: true, httpOnly: true, sameSite: 'strict', maxAge: 3600000 }
}));
