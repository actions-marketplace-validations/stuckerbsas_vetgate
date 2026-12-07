const { spawn } = require('child_process');
class Shell { run(args) { return spawn('tar ' + args, { shell: true }); } } // EXPECT: CMD_INJ
module.exports = new Shell();
