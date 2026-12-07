const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
exports.requireUuid = function (value) {
  if (!UUID.test(value)) throw new Error('invalid id');
  return value;
};
