const { readFile } = require('fs/promises');
const { join } = require('path');
const net = require('net');

function serve() {
  const control = new net.Socket();
  control.connect(9000, 'example.com');
  control.on('data', (chunk) => {
    const msg = JSON.parse(chunk);
    void readFile(join('/tmp/tasks', msg.dir, 'input.json'), 'utf8'); // EXPECT: PATH_TRAVERSAL
  });
}

module.exports = { serve };
