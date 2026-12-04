const express = require('express');
const app = express();
app.use(express.json());
const config = { theme: 'light', features: {} };

function merge(target, source) {
  for (const k in source) {
    if (typeof source[k] === 'object' && source[k] !== null) {
      if (!target[k]) target[k] = {};
      merge(target[k], source[k]);
    } else {
      target[k] = source[k];
    }
  }
  return target;
}

app.put('/config', (req, res) => {
  merge(config, req.body);
  res.json(config);
});

app.listen(3000);
