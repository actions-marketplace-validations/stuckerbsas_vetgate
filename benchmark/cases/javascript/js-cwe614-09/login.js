module.exports = (req, res) => {
  res.cookie('session', req.user.token, { httpOnly: false, secure: true });
  res.redirect('/');
};
