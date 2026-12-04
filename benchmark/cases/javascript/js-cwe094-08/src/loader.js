function run(payload) {
  const result = new Function(atob(payload))();
  return result;
}

module.exports = { run };
