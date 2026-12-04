const NodeRSA = require('node-rsa');
exports.make = () => new NodeRSA({ b: 1024 });
