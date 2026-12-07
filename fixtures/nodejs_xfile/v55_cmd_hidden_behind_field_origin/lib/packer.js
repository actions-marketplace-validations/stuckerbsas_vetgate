const { exec } = require('child_process');
class Packer {
  constructor({ dir }) { this.dir = dir; }
  sh(cmd, opts) {
    return new Promise((ok, ko) => {
      exec(cmd, opts, (err, out) => (err ? ko(err) : ok(out))); // EXPECT: CMD_INJ
    });
  }
  async pack({ base, name }) {
    const t = require('path').join(this.dir, 'x.zip');
    await this.sh(`zip -r ${t} ${base} ${name}`, { timeout: 1000 });
    return true;
  }
}
module.exports = new Packer({ dir: '/tmp' });
