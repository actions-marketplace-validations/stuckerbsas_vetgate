// FIXTURE-RULES: SQL_INJ, CMD_INJ, OPEN_REDIRECT, MASS_ASSIGNMENT_ROLE, JWT_VALIDATION_DISABLED, LOG_SENSITIVE_DATA, HARDCODED_SECRET
import express from 'express';
import knexLib from 'knex';
import { Sequelize, literal } from 'sequelize';
import { DataSource } from 'typeorm';
import { PrismaClient } from '@prisma/client';
import { drizzle } from 'drizzle-orm/node-postgres';
import { sql } from 'drizzle-orm';
import { exec, execSync, spawn } from 'child_process';
import jwt from 'jsonwebtoken';
import { z } from 'zod';
import pino from 'pino';
import { Pool } from 'pg';

const app = express();
const knex = knexLib({ client: 'pg' });
const sequelize = new Sequelize('sqlite::memory:');
const prisma = new PrismaClient();
const ds = new DataSource({ type: 'sqlite', database: 'x' });
const db = drizzle(new Pool());
const log = pino();

// ---- query builder fragments and identifiers
app.get('/o1', async (req, res) => { res.json(await knex('t').orderByRaw(`${req.query.sort} ${req.query.dir}`)); }); // EXPECT: SQL_INJ
app.get('/o2', async (req, res) => {
  const dir = req.query.dir === 'desc' ? 'desc' : 'asc';
  res.json(await knex('t').orderByRaw(`${req.query.sort} ${dir}`)); // EXPECT: SQL_INJ
});
app.get('/o3', async (req, res) => {
  const col = ['name', 'created'].includes(String(req.query.sort)) ? String(req.query.sort) : 'name';
  res.json(await knex('t').orderByRaw(`${col} asc`));
});
app.get('/o4', async (req, res) => { res.json(await knex('t').whereRaw('name = ' + req.query.n)); }); // EXPECT: SQL_INJ
app.get('/o5', async (req, res) => { res.json(await knex.raw(`select * from t where id = ${req.params.id}`)); }); // EXPECT: SQL_INJ
app.get('/o6', async (req, res) => { res.json(await sequelize.models.User.findAll({ order: [literal(req.query.sort as string)] })); }); // EXPECT: SQL_INJ
app.get('/o7', async (req, res) => { res.json(await sequelize.models.User.findAll({ where: literal(`name = '${req.query.n}'`) })); }); // EXPECT: SQL_INJ
app.get('/o8', async (req, res) => { res.json(await ds.createQueryBuilder().select('u').from('user', 'u').orderBy(req.query.sort as string).getMany()); }); // EXPECT: SQL_INJ
app.get('/o9', async (req, res) => { res.json(await ds.createQueryBuilder().select('u').from('user', 'u').where(`u.name = '${req.query.n}'`).getMany()); }); // EXPECT: SQL_INJ
app.get('/o10', async (req, res) => { res.json(await prisma.$queryRawUnsafe('select * from t order by ' + req.query.sort)); }); // EXPECT: SQL_INJ
app.get('/o11', async (req, res) => { res.json(await db.execute(sql.raw(`select * from t where a = '${req.query.a}'`))); }); // EXPECT: SQL_INJ
app.get('/o12', async (req, res) => { res.json(await db.execute(sql`select * from t where a = ${req.query.a}`)); });
app.get('/o13', async (req, res) => { res.json(await knex('t').orderBy(req.query.sort as string)); });
app.get('/o14', async (req, res) => { res.json(await knex('t').whereRaw('name = ?', [req.query.n as string])); });

// ---- command strings built with map/join, shell:true and sh -c
app.post('/c1', (req, res) => { exec(['ls', ...req.body.args].join(' ')); res.end(); }); // EXPECT: CMD_INJ
app.post('/c2', (req, res) => { exec(req.body.files.map((f: string) => `cat ${f}`).join(' && ')); res.end(); }); // EXPECT: CMD_INJ
app.post('/c3', (req, res) => { spawn('sh', ['-c', `tar xf ${req.body.name}`]); res.end(); }); // EXPECT: CMD_INJ
app.post('/c4', (req, res) => { spawn('ls', [req.body.dir], { shell: true }); res.end(); }); // EXPECT: CMD_INJ
app.post('/c5', (req, res) => { spawn('ls', ['-l', req.body.dir]); res.end(); });
app.post('/c6', (req, res) => { execSync(`convert ${req.body.a} ${req.body.b}`); res.end(); }); // EXPECT: CMD_INJ
app.post('/c7', (req, res) => { const args = ['-n', req.body.n].join(' '); spawn('head ' + args, { shell: '/bin/bash' }); res.end(); }); // EXPECT: CMD_INJ

// ---- redirects
app.get('/r1', (req, res) => { res.redirect(req.query.next as string); }); // EXPECT: OPEN_REDIRECT
app.get('/r2', (req, res) => { res.redirect(decodeURIComponent(req.query.next as string)); }); // EXPECT: OPEN_REDIRECT
app.get('/r3', (req, res) => { res.setHeader('Location', req.query.next as string); res.status(302).end(); }); // EXPECT: OPEN_REDIRECT
app.get('/r4', (req, res) => { res.status(302).set('Location', String(req.query.next).trim()).end(); }); // EXPECT: OPEN_REDIRECT
app.get('/r5', (req, res) => { const t = new URL(req.query.next as string, 'http://x'); res.redirect(t.toString()); }); // EXPECT: OPEN_REDIRECT
export async function GET(request: Request) { const n = new URL(request.url).searchParams.get('next')!; return Response.redirect(n); } // EXPECT: OPEN_REDIRECT
export const fastifyRedirect = (reply: any, request: any) => { reply.redirect(request.query.next); }; // EXPECT: OPEN_REDIRECT
export const koaRedirect = async (ctx: any) => { ctx.redirect(ctx.query.next); }; // EXPECT: OPEN_REDIRECT
app.get('/r6', (req, res) => { const n = String(req.query.next); res.redirect(n.startsWith('/') && !n.startsWith('//') ? n : '/'); });
app.get('/r7', (req, res) => { res.redirect('/home?next=' + encodeURIComponent(String(req.query.next))); });
const HOSTS = new Set(['example.com']);
app.get('/r8', (req, res) => { const u = new URL(String(req.query.next)); if (!HOSTS.has(u.hostname)) { return res.sendStatus(400); } res.redirect(u.toString()); });

// ---- mass assignment: schema that lets everything through, then ORM write
const OpenSchema = z.object({ name: z.string() }).passthrough();
const AnySchema = z.any();
const RecSchema = z.record(z.string(), z.unknown());
const StrictSchema = z.object({ name: z.string() }).strict();
app.post('/m1', async (req, res) => { const d = OpenSchema.parse(req.body); await prisma.user.update({ where: { id: 1 }, data: d }); res.end(); }); // EXPECT: MASS_ASSIGNMENT_ROLE
app.post('/m2', async (req, res) => { const d = AnySchema.parse(req.body); await prisma.user.create({ data: d }); res.end(); }); // EXPECT: MASS_ASSIGNMENT_ROLE
app.post('/m3', async (req, res) => { const d = RecSchema.parse(req.body); await prisma.user.update({ where: { id: 1 }, data: d }); res.end(); }); // EXPECT: MASS_ASSIGNMENT_ROLE
app.post('/m4', async (req, res) => { await prisma.user.update({ where: { id: 1 }, data: req.body }); res.end(); }); // EXPECT: MASS_ASSIGNMENT_ROLE
app.post('/m5', async (req, res) => { const d = StrictSchema.parse(req.body); await prisma.user.update({ where: { id: 1 }, data: d }); res.end(); });
app.post('/m6', async (req, res) => { const { name } = req.body; await prisma.user.update({ where: { id: 1 }, data: { name } }); res.end(); });
app.post('/m7', async (req, res) => { await ds.getRepository('User').save({ ...req.body, id: 1 }); res.end(); }); // EXPECT: MASS_ASSIGNMENT_ROLE

// ---- JWT claims decoded and later trusted
app.use((req: any, res, next) => { req.user = jwt.decode(String(req.headers.authorization).slice(7)); next(); }); // EXPECT: JWT_VALIDATION_DISABLED
const sessions = new Map<string, any>();
app.use((req: any, res, next) => { const c = jwt.decode(req.cookies.sid); sessions.set('cur', c); next(); }); // EXPECT: JWT_VALIDATION_DISABLED
app.get('/admin', (req: any, res) => { if (req.user?.role === 'admin') { res.send('ok'); } else { res.sendStatus(403); } });
app.use((req: any, res, next) => { try { req.user = jwt.verify(String(req.headers.authorization).slice(7), process.env.JWT_KEY!); next(); } catch { res.sendStatus(401); } });

// ---- secrets placed in an object by a helper, then logged
function buildCtx(req: any) { return { user: req.body.user, card: req.body.cardNumber, auth: req.headers.authorization }; }
app.post('/l1', (req, res) => { const c = buildCtx(req); log.info(c); res.end(); }); // EXPECT: LOG_SENSITIVE_DATA
app.post('/l2', (req, res) => { console.log('payment', { card: req.body.cardNumber }); res.end(); }); // EXPECT: LOG_SENSITIVE_DATA
app.post('/l3', (req, res) => { log.info({ headers: req.headers }); res.end(); }); // EXPECT: LOG_SENSITIVE_DATA
app.post('/l4', (req, res) => { log.info({ user: req.body.user }); res.end(); });
app.post('/l5', (req, res) => { const { password, ...rest } = req.body; log.info(rest); res.end(); });

// ---- credentials assembled from fragments, spread into connection options
const part1 = 'hunter';
const part2 = '2-prod';
const creds = { user: 'app', password: part1 + part2 };
const pool = new Pool({ host: 'db', ...creds }); // EXPECT: HARDCODED_SECRET

const pool3 = new Pool({ host: 'db', user: 'app', password: ['pass', 'word', '123'].join('') }); // EXPECT: HARDCODED_SECRET
const pool4 = new Pool({ host: 'db', user: 'app', password: `${'pa'}${'ss1234'}` }); // EXPECT: HARDCODED_SECRET
const pool5 = new Pool({ host: 'db', user: 'app', password: process.env.DB_PASSWORD });
const ds2 = new DataSource({ type: 'postgres', host: 'db', ...{ password: "literal-pass" } });
const MASK_KEYS = ['password', 'authorization'];
function scrubHeaders(h: Record<string, unknown>) { const o: any = {}; for (const [k, v] of Object.entries(h)) { o[k] = MASK_KEYS.includes(k) ? '***' : v; } return o; }
function entryFor(req: any) { return { path: req.path, headers: scrubHeaders(req.headers) }; }
app.post('/l6', (req, res) => { log.info(entryFor(req)); res.end(); });
