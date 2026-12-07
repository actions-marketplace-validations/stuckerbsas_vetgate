const COLUMNS = Object.freeze({ title: 'b.title', pages: 'b.page_count', added: 'b.created_at' });
const DIRECTIONS = Object.freeze({ asc: 'ASC', desc: 'DESC' });

function orderingFor(column, direction) {
  const key = Object.prototype.hasOwnProperty.call(COLUMNS, column) ? column : 'title';
  const d = typeof direction === 'string' ? direction.toLowerCase() : '';
  const dir = Object.prototype.hasOwnProperty.call(DIRECTIONS, d) ? DIRECTIONS[d] : DIRECTIONS.asc;
  return { key, expr: COLUMNS[key], dir };
}

module.exports = { orderingFor };
