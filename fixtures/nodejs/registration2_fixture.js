// FIXTURE-RULES: HARDCODED_SECRET
// (low in this folder: tooling paths demote connection-setting passwords)
const { Pool } = require('pg');

// password assembled from constants through a parameter default
const PARTS = ['dev', 'pass', 'word1'];
function asm(parts = PARTS) { return parts.join('-'); }
const defaults = { host: 'h', user: 'u', password: asm() };
function make(o) { return new Pool({ ...defaults, ...o }); } // EXPECT: HARDCODED_SECRET

