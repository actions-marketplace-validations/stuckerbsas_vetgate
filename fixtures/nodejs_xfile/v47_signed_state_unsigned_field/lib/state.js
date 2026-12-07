const { createHmac, timingSafeEqual } = require('crypto');
exports.decodeState = (req) => {
  if (typeof req.query.state !== 'string') return undefined;
  const state = JSON.parse(req.query.state);
  if (!state.nonce || !state.hash) return undefined;
  const expected = createHmac('sha256', process.env.SECRET).update(`${state.nonce}:${req.session.user.id}`).digest();
  const actual = Buffer.from(state.hash, 'hex');
  if (expected.length !== actual.length || !timingSafeEqual(expected, actual)) return undefined;
  return state;
};
