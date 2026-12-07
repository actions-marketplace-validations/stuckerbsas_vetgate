const path = require('path');
const { isContainedWithin } = require('./paths');

class Loader {
  constructor(dir) {
    this.dir = dir;
  }

  resolveIcon(url) {
    const filePath = path.resolve(this.dir, url.substring(7));
    return isContainedWithin(this.dir, filePath) ? filePath : undefined;
  }
}

module.exports = { Loader };
