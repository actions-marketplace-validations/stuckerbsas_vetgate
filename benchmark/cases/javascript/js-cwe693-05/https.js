const https = require('https');
const fs = require('fs');
const server = https.createServer({ key: fs.readFileSync('k.pem'), cert: fs.readFileSync('c.pem') }, (req, res) => {
  res.end('hi');
});
server.listen(443);
