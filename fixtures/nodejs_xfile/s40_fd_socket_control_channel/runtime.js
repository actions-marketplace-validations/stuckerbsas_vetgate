const { readFile } = require('fs/promises');
const { join } = require('path');
const { Socket } = require('net');

function serveTasks(control) {
  control.on('data', (chunk) => {
    const msg = JSON.parse(chunk);
    void readFile(join('/tmp/tasks', msg.dir, 'input.json'), 'utf8');
  });
}

function startRuntime() {
  // descriptor 3 is the control channel the parent process handed to this one
  const control = new Socket({ fd: 3, readable: true, writable: true });
  serveTasks(control);
}

module.exports = { startRuntime };
