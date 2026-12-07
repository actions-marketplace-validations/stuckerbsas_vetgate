function tenantContext(req, res, next) {
  const schema = req.get('x-tenant-schema');
  req.tenant = { schema, at: Date.now() };
  next();
}
module.exports = { tenantContext };
