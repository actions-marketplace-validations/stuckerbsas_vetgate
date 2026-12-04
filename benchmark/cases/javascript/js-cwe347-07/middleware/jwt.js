const jwt = require('jsonwebtoken');

module.exports = async function jwtMiddleware(ctx, next) {
  const token = ctx.headers.authorization?.split(' ')[1];
  ctx.state.user = jwt.verify(token, ctx.app.context.secret, { audience: 'web', issuer: 'auth.example.com' });
  await next();
};
