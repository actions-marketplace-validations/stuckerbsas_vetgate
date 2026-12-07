const sh = require('../lib/sh');
module.exports = (app) => app.get('/t', (req, res) => { const p = sh.run(req.query.args); p.stdout.pipe(res); });
