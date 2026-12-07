const fs = require('fs');
const path = require('path');
const { safeName } = require('./names');
exports.read = async (name) => fs.promises.readFile(path.join('/srv/files', safeName(name)), 'utf8');
