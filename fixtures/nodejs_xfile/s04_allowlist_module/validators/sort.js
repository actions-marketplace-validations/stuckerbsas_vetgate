const DIRECTIONS = ['asc', 'desc'];
exports.safeDirection = function (value) {
  return DIRECTIONS.includes(value) ? value : 'asc';
};
