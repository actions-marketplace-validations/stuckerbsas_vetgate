function readPayload(payload) {
  const text = atob(payload);
  return JSON.parse(text);
}

module.exports = { readPayload };
