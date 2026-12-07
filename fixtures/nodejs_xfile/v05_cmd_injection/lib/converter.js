const { exec } = require('child_process');
exports.toPdf = function (file, done) {
  exec('libreoffice --convert-to pdf ' + file, done); // EXPECT: CMD_INJ
};
