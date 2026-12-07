const db = require('../db');
const { toId } = require('../lib/ids');
exports.show = async (request, response) => {
  response.json(await db.query(`SELECT * FROM orders WHERE id = ${toId(request.params.id)}`));
};
