exports.sendBack = (res, to) => {
  res.redirect(`${to}`); // EXPECT: OPEN_REDIRECT
};
