const path = require('path');

function isContainedWithin(parent, child) {
  const rel = path.relative(parent, child);
  return !!rel && !rel.startsWith('..') && !path.isAbsolute(rel);
}

module.exports = { isContainedWithin };
