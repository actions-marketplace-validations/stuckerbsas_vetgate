function go(res, target) {
  res.redirect(target); // EXPECT: OPEN_REDIRECT
}
module.exports = { go };
