let attempts = 0;

function start(name) {
  attempts += 1;
  return name + ':' + attempts;
}

function schedule() {
  setTimeout(() => start('poller'), 5000);
  setTimeout(start, 10000, 'late');
}

module.exports = { schedule };
