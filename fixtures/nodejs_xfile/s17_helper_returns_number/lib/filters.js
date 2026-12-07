exports.getLimit = (req) => {
  const n = Number(req.query.limit);
  return Number.isInteger(n) && n > 0 && n < 100 ? n : 20;
};
