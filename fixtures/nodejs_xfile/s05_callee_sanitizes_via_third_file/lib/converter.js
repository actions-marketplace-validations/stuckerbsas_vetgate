const { exec } = require('child_process');
const { cleanName } = require('./clean');
exports.toPdf = function (file, done) {
  exec('libreoffice --convert-to pdf ' + cleanName(file), done);
};
