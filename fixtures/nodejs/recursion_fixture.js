// FIXTURE-RULES: CMD_INJ
// Recursive callbacks and self-referencing helpers must not hang or crash the analysis.
const { exec } = require('child_process');
function walk(node) { return node.children.map(walk); }
function flat(list) { return list.map((x) => (Array.isArray(x) ? flat(x) : x)); }
const tree = { children: [] };
walk(tree);
flat([1, [2, 3]]);
app.post('/rec', (req, res) => { const out = flat(req.body.items); exec(out[0]); res.end(); }); // EXPECT: CMD_INJ
