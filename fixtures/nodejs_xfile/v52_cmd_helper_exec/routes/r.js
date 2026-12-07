const express = require('express'); const { run } = require('../lib/runner');
const router = express.Router();
router.get('/ping', (req, res) => { run('ping -c 1 ' + req.query.host, (e, out) => res.send(out)); });
module.exports = router;
