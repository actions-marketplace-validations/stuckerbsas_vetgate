const { execFile } = require('child_process');
exports.toPdf = function (file, done) {
  execFile('libreoffice', ['--convert-to', 'pdf', file], done);
};
