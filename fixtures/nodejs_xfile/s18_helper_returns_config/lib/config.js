exports.tableName = (req) => (req.tenant ? 'items_' + 'tenant' : 'items');
