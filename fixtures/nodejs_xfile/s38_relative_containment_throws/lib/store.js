const { rm } = require('fs/promises');
const { relative, resolve, sep } = require('path');

class PackageStore {
  constructor(folder) {
    this.folder = folder;
  }

  resolveDirectory(name) {
    const base = `${this.folder}/node_modules`;
    const dir = `${base}/${name}`;
    const rel = relative(resolve(base), resolve(dir));
    if (rel === '' || rel.startsWith('..') || rel.split(sep).join('/') !== name) {
      throw new Error('Invalid package name');
    }
    return dir;
  }

  note(name, other) {
    console.error('failed', { packageName: other.pkg.name, name });
  }

  async remove(name) {
    const dir = this.resolveDirectory(name);
    await rm(dir, { recursive: true, force: true });
  }
}

module.exports = { PackageStore };
