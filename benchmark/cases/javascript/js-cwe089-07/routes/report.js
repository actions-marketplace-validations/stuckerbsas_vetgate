const Router = require('koa-router');
const knex = require('knex')({ client: 'mysql2', connection: process.env.DB_URL });
const router = new Router();

const SORTABLE = { total: 'total', date: 'created_at' };

router.get('/report', async (ctx) => {
  const col = SORTABLE[ctx.query.sort] || 'created_at';
  const rows = await knex.raw('SELECT id, total FROM invoices WHERE tenant = ? ORDER BY ' + col, [ctx.state.tenant]);
  ctx.body = rows[0];
});

module.exports = router;
