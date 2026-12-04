module.exports = (req, res) => {
  res.cookie('theme', req.query.t, { httpOnly: false });
  res.redirect('/');
};
