const COLUMNS = { name: 'name', date: 'created_at', total: 'total_cents' };
exports.column = (key) => COLUMNS[key] || 'name';
