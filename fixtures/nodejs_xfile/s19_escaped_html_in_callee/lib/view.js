const escapeHtml = require('escape-html');
function greet(res, name) {
  res.send('<h1>Hello ' + escapeHtml(name) + '</h1>');
}
module.exports = { greet };
