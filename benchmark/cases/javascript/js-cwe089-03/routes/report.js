const Router = require('koa-router');
const mysql = require('mysql2/promise');
const router = new Router();

function orderClause(col, dir) {
  return ' ORDER BY ' + col + ' ' + dir;
}

router.get('/report', async (ctx) => {
  const conn = await mysql.createConnection(process.env.DB_URL);
  const sql = 'SELECT id, total FROM invoices' + orderClause(ctx.query.sort, ctx.query.dir);
  const [rows] = await conn.execute(sql);
  ctx.body = rows;
});

module.exports = router;
