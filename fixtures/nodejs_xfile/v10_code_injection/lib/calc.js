exports.run = (expr) => {
  return eval(expr); // EXPECT: CODE_INJECTION
};
