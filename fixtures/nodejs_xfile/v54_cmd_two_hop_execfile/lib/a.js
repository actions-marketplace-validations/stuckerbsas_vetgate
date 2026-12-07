const { execFile } = require('child_process');
module.exports.git = (branch) => new Promise((ok) => execFile('sh', ['-c', 'git checkout ' + branch], (e, o) => ok(o))); // EXPECT: CMD_INJ
