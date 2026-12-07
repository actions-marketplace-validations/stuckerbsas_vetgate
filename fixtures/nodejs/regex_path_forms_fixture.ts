// FIXTURE-RULES: REGEX_INJECTION, PATH_TRAVERSAL
// FIXTURE-MIN-SEVERITY: medium
// Safe forms and vulnerable twins for regex-from-input and path traversal (frameworks with a root option, containment checks, constant maps, RE2).
import express from 'express';
import fs from 'fs';
import path from 'path';
import send from 'send';
import RE2 from 're2';
import { z } from 'zod';
const app = express();
const ROOT = path.resolve('/srv/data');
const KINDS: Record<string, RegExp> = { a: /^a+$/, b: /^b+$/ };
app.use('/static', express.static(ROOT));
// ---- regex safe forms
app.get('/r1', (req: any, res: any) => { const hit = 'abc'.includes(String(req.query.q)); res.json(hit); });
app.get('/r2', (req: any, res: any) => { const re = KINDS[String(req.query.k)]; res.json(re ? re.test(String(req.query.q)) : false); });
app.get('/r3', (req: any, res: any) => { const re = new RE2(String(req.query.q)); res.json(re.test('abc')); });
app.get('/r4', (req: any, res: any) => { let re: RegExp; switch (req.query.k) { case 'a': re = /^a/; break; default: re = /^b/; } res.json(re.test(String(req.query.q))); });
app.get('/r5', (req: any, res: any) => { const q = z.string().uuid().parse(req.query.q); res.json(new RegExp(q).test('x')); });
app.get('/r6', (req: any, res: any) => { res.json(/^[a-z]+$/.test(String(req.query.q))); });
app.get('/r7', (req: any, res: any) => { const q = String(req.query.q); res.json('abc'.replace(q, 'x')); });
app.get('/r8', (req: any, res: any) => { const q = String(req.query.q); res.json('a,b'.split(q)); });
// ---- regex vulnerable
app.get('/v1', (req: any, res: any) => { res.json(new RegExp(String(req.query.q)).test('x')); }); // EXPECT: REGEX_INJECTION
app.get('/v2', (req: any, res: any) => { res.json('abc'.search(String(req.query.q))); }); // EXPECT: REGEX_INJECTION
app.get('/v3', (req: any, res: any) => { res.json(new RegExp(String(req.query.q).slice(0, 20)).test('x')); });
// ---- path safe forms
app.get('/p1', (req: any, res: any) => { res.sendFile(String(req.query.n), { root: ROOT }); });
app.get('/p2', (req: any, res: any) => { send(req, String(req.query.n), { root: ROOT }).pipe(res); });
app.get('/p3', (req: any, res: any) => { const id = parseInt(req.query.id, 10); res.sendFile(path.join(ROOT, `${id}.json`)); });
const DB: Record<string, { file: string }> = { a: { file: '/srv/data/a.txt' } };
app.get('/p4', (req: any, res: any) => { const rec = DB[String(req.query.k)]; res.sendFile(rec.file); });
app.get('/p5', async (req: any, res: any) => { const real = await fs.promises.realpath(path.join(ROOT, String(req.query.n))); if (!real.startsWith(ROOT + path.sep)) { return res.sendStatus(403); } res.sendFile(real); });
app.get('/p6', (req: any, res: any) => { const full = path.resolve(ROOT, String(req.query.n)); if (full !== ROOT && !full.startsWith(ROOT + path.sep)) { return res.sendStatus(403); } res.sendFile(full); });
app.get('/p7', (req: any, res: any) => { const full = path.join(ROOT, String(req.query.n)); const rel = path.relative(ROOT, full); if (rel.startsWith('..') || path.isAbsolute(rel)) { return res.sendStatus(403); } fs.createReadStream(full).pipe(res); });
// ---- path vulnerable
app.get('/w1', (req: any, res: any) => { const full = path.resolve(ROOT, String(req.query.n)); if (!full.startsWith(ROOT)) { return res.sendStatus(403); } res.sendFile(full); }); // EXPECT: PATH_TRAVERSAL
app.get('/w2', (req: any, res: any) => { res.sendFile(path.join(ROOT, String(req.query.n))); }); // EXPECT: PATH_TRAVERSAL
