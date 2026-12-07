const x = require('../lib/x');
module.exports = (app) => app.post('/o', (req, res) => { x.open({ path: req.body.path }); res.end(); });
