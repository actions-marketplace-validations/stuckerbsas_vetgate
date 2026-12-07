const { exec } = require('child_process');
exports.open = (opts) => exec('xdg-open ' + opts.path); // EXPECT: CMD_INJ
