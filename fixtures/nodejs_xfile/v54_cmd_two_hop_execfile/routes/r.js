const b = require('../lib/b');
module.exports = (app) => app.post('/sw', async (req, res) => res.send(await b.switchTo(req.body.branch)));
