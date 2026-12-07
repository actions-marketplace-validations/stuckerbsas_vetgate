const { exec } = require('child_process');
function run(cmd, cb) { exec(cmd, cb); } // EXPECT: CMD_INJ
module.exports = { run };
