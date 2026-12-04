module.exports = (req, res, next) => {
  res.removeHeader('Strict-Transport-Security');
  next();
};
