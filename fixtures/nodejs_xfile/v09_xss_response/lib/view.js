function greet(res, name) {
  res.send('<h1>Hello ' + name + '</h1>'); // EXPECT: XSS_RAW_HTML
}
module.exports = { greet };
