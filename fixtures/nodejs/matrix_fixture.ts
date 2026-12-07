// FIXTURE-RULES: SQL_INJ, PATH_TRAVERSAL, SSRF, OPEN_REDIRECT, CMD_INJ, XSS_RAW_HTML, NOSQL_INJ, CODE_INJECTION
// FIXTURE-MIN-SEVERITY: medium
// Per-sink matrix: the same validated value must stay clean when stored in an object / map / array and read back, when a same-file helper
// returns the clean value / a boolean / throws, when a schema validates it, and when an early return guards it. Positive controls are marked.
import express from 'express';
import fs from 'fs';
import { exec } from 'child_process';
import { Pool } from 'pg';
import vm from 'vm';
import { MongoClient } from 'mongodb';
import { z } from 'zod';
const app = express();
const pool = new Pool();
const ALLOWED = new Set(['alpha', 'beta']);
const ALLOWED_LIST = ['alpha', 'beta'];
const EnumSchema = z.enum(['alpha', 'beta']);

function pick(v: string): string { return ALLOWED.has(v) ? v : 'alpha'; }
function isOk(v: string): boolean { return ALLOWED.has(v); }
function mustBeOk(v: string): void { if (!ALLOWED.has(v)) { throw new Error('bad'); } }

// ---------------- SQL
const q = (v: string) => `select * from t where c = '${v}'`;
app.get('/sql0', async (req, res) => { res.json(await pool.query(`select * from t where c = '${req.query.v}'`)); }); // EXPECT: SQL_INJ
app.get('/sql1', async (req, res) => { const v = String(req.query.v); if (!ALLOWED.has(v)) return res.sendStatus(400); res.json(await pool.query(`select * from t where c = '${v}'`)); });
app.get('/sql2', async (req, res) => { const o = { v: pick(String(req.query.v)) }; res.json(await pool.query(`select * from t where c = '${o.v}'`)); });
app.get('/sql3', async (req, res) => { const m = new Map([['v', pick(String(req.query.v))]]); res.json(await pool.query(`select * from t where c = '${m.get('v')}'`)); });
app.get('/sql4', async (req, res) => { const v = String(req.query.v); if (!isOk(v)) return res.sendStatus(400); res.json(await pool.query(`select * from t where c = '${v}'`)); });
app.get('/sql5', async (req, res) => { const v = String(req.query.v); mustBeOk(v); res.json(await pool.query(`select * from t where c = '${v}'`)); });
app.get('/sql6', async (req, res) => { const v = EnumSchema.parse(req.query.v); res.json(await pool.query(`select * from t where c = '${v}'`)); });
app.get('/sql7', async (req, res) => { const arr = [pick(String(req.query.v))]; res.json(await pool.query(`select * from t where c = '${arr[0]}'`)); });
app.get('/sql8', async (req, res) => { const v = ALLOWED_LIST.includes(String(req.query.v)) ? String(req.query.v) : 'alpha'; res.json(await pool.query(`select * from t where c = '${v}'`)); });

// ---------------- path
app.get('/p0', (req, res) => { res.send(fs.readFileSync('/data/' + req.query.v)); }); // EXPECT: PATH_TRAVERSAL
app.get('/p1', (req, res) => { const v = String(req.query.v); if (!ALLOWED.has(v)) return res.sendStatus(400); res.send(fs.readFileSync('/data/' + v)); });
app.get('/p2', (req, res) => { const o = { v: pick(String(req.query.v)) }; res.send(fs.readFileSync('/data/' + o.v)); });
app.get('/p3', (req, res) => { const m = new Map([['v', pick(String(req.query.v))]]); res.send(fs.readFileSync('/data/' + m.get('v'))); });
app.get('/p4', (req, res) => { const v = String(req.query.v); if (!isOk(v)) return res.sendStatus(400); res.send(fs.readFileSync('/data/' + v)); });
app.get('/p5', (req, res) => { const v = String(req.query.v); mustBeOk(v); res.send(fs.readFileSync('/data/' + v)); });
app.get('/p6', (req, res) => { const v = EnumSchema.parse(req.query.v); res.send(fs.readFileSync('/data/' + v)); });

// ---------------- SSRF
app.get('/f0', async (req, res) => { res.json(await (await fetch(String(req.query.v))).json()); }); // EXPECT: SSRF
app.get('/f1', async (req, res) => { const v = String(req.query.v); if (!ALLOWED.has(v)) return res.sendStatus(400); res.json(await (await fetch(v)).json()); });
app.get('/f2', async (req, res) => { const o = { v: pick(String(req.query.v)) }; res.json(await (await fetch(o.v)).json()); });
app.get('/f4', async (req, res) => { const v = String(req.query.v); if (!isOk(v)) return res.sendStatus(400); res.json(await (await fetch(v)).json()); });
app.get('/f5', async (req, res) => { const v = String(req.query.v); mustBeOk(v); res.json(await (await fetch(v)).json()); });
app.get('/f6', async (req, res) => { const v = EnumSchema.parse(req.query.v); res.json(await (await fetch(v)).json()); });

// ---------------- redirect
app.get('/r0', (req, res) => { res.redirect(String(req.query.v)); }); // EXPECT: OPEN_REDIRECT
app.get('/r1', (req, res) => { const v = String(req.query.v); if (!ALLOWED.has(v)) return res.sendStatus(400); res.redirect(v); });
app.get('/r2', (req, res) => { const o = { v: pick(String(req.query.v)) }; res.redirect(o.v); });
app.get('/r4', (req, res) => { const v = String(req.query.v); if (!isOk(v)) return res.sendStatus(400); res.redirect(v); });
app.get('/r5', (req, res) => { const v = String(req.query.v); mustBeOk(v); res.redirect(v); });
app.get('/r6', (req, res) => { const v = EnumSchema.parse(req.query.v); res.redirect(v); });

// ---------------- command
app.get('/c0', (req, res) => { exec('ls ' + req.query.v); res.end(); }); // EXPECT: CMD_INJ
app.get('/c2', (req, res) => { const o = { v: pick(String(req.query.v)) }; exec('ls ' + o.v); res.end(); });
app.get('/c4', (req, res) => { const v = String(req.query.v); if (!isOk(v)) return res.sendStatus(400); exec('ls ' + v); res.end(); });
app.get('/c5', (req, res) => { const v = String(req.query.v); mustBeOk(v); exec('ls ' + v); res.end(); });
app.get('/c6', (req, res) => { const v = EnumSchema.parse(req.query.v); exec('ls ' + v); res.end(); });

const coll = new MongoClient('mongodb://localhost').db('d').collection('c');
// ---------------- map / array carriers for SSRF, redirect, cmd
app.get('/f7', async (req, res) => { const m = new Map<string, string>(); m.set('v', pick(String(req.query.v))); res.json(await (await fetch(m.get('v') as string)).json()); });
app.get('/f8', async (req, res) => { const a = [pick(String(req.query.v))]; res.json(await (await fetch(a[0])).json()); });
app.get('/f9', async (req, res) => { const a = [String(req.query.v)]; res.json(await (await fetch(a[0])).json()); }); // EXPECT: SSRF
app.get('/r7', (req, res) => { const m = new Map<string, string>(); m.set('v', pick(String(req.query.v))); res.redirect(m.get('v') as string); });
app.get('/r8', (req, res) => { const a = [pick(String(req.query.v))]; res.redirect(a[0]); });
app.get('/r9', (req, res) => { const a = [String(req.query.v)]; res.redirect(a[0]); }); // EXPECT: OPEN_REDIRECT
app.get('/c7', (req, res) => { const m = new Map<string, string>(); m.set('v', pick(String(req.query.v))); exec('ls ' + m.get('v')); res.end(); });
app.get('/c8', (req, res) => { const a = [pick(String(req.query.v))]; exec('ls ' + a[0]); res.end(); });
app.get('/c9', (req, res) => { const a = [String(req.query.v)]; exec('ls ' + a[0]); res.end(); }); // EXPECT: CMD_INJ
// ---------------- XSS
app.get('/x0', (req, res) => { res.send('<p>' + req.query.v + '</p>'); }); // EXPECT: XSS_RAW_HTML
app.get('/x1', (req, res) => { const v = String(req.query.v); if (!ALLOWED.has(v)) return res.sendStatus(400); res.send('<p>' + v + '</p>'); });
app.get('/x2', (req, res) => { const o = { v: pick(String(req.query.v)) }; res.send('<p>' + o.v + '</p>'); });
app.get('/x3', (req, res) => { const m = new Map<string, string>(); m.set('v', pick(String(req.query.v))); res.send('<p>' + m.get('v') + '</p>'); });
app.get('/x4', (req, res) => { const v = String(req.query.v); if (!isOk(v)) return res.sendStatus(400); res.send('<p>' + v + '</p>'); });
app.get('/x5', (req, res) => { const v = String(req.query.v); mustBeOk(v); res.send('<p>' + v + '</p>'); });
app.get('/x6', (req, res) => { const v = EnumSchema.parse(req.query.v); res.send('<p>' + v + '</p>'); });
app.get('/x7', (req, res) => { const a = [pick(String(req.query.v))]; res.send('<p>' + a[0] + '</p>'); });
// ---------------- NoSQL
app.get('/n0', async (req, res) => { res.json(await coll.find({ name: req.query.v }).toArray()); }); // EXPECT: NOSQL_INJ
app.get('/n1', async (req, res) => { const v = String(req.query.v); if (!ALLOWED.has(v)) return res.sendStatus(400); res.json(await coll.find({ name: v }).toArray()); });
app.get('/n2', async (req, res) => { const o = { v: pick(String(req.query.v)) }; res.json(await coll.find({ name: o.v }).toArray()); });
app.get('/n3', async (req, res) => { const m = new Map<string, string>(); m.set('v', pick(String(req.query.v))); res.json(await coll.find({ name: m.get('v') }).toArray()); });
app.get('/n4', async (req, res) => { const v = String(req.query.v); if (!isOk(v)) return res.sendStatus(400); res.json(await coll.find({ name: v }).toArray()); });
app.get('/n5', async (req, res) => { const v = String(req.query.v); mustBeOk(v); res.json(await coll.find({ name: v }).toArray()); });
app.get('/n6', async (req, res) => { const v = EnumSchema.parse(req.query.v); res.json(await coll.find({ name: v }).toArray()); });
// ---------------- code injection
app.get('/e0', (req, res) => { res.json(vm.runInNewContext(String(req.query.v))); }); // EXPECT: CODE_INJECTION
app.get('/e1', (req, res) => { const v = String(req.query.v); if (!ALLOWED.has(v)) return res.sendStatus(400); res.json(vm.runInNewContext(v)); });
app.get('/e2', (req, res) => { const o = { v: pick(String(req.query.v)) }; res.json(vm.runInNewContext(o.v)); });
app.get('/e3', (req, res) => { const a = [pick(String(req.query.v))]; res.json(vm.runInNewContext(a[0])); });
app.get('/e4', (req, res) => { const v = String(req.query.v); if (!isOk(v)) return res.sendStatus(400); res.json(vm.runInNewContext(v)); });
app.get('/e5', (req, res) => { const v = String(req.query.v); mustBeOk(v); res.json(vm.runInNewContext(v)); });
app.get('/e6', (req, res) => { const v = EnumSchema.parse(req.query.v); res.json(vm.runInNewContext(v)); });
