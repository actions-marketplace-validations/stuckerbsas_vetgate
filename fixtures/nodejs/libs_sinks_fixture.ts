// FIXTURE-RULES: SQL_INJ, NOSQL_INJ, CMD_INJ, SSRF, PATH_TRAVERSAL, XXE, LOG_SENSITIVE_DATA, CODE_INJECTION
// One vulnerable use per library sink (request data straight in).
import express from 'express';
import { Pool } from 'pg';
import mysql from 'mysql2/promise';
import Database from 'better-sqlite3';
import { Sequelize } from 'sequelize';
import { DataSource } from 'typeorm';
import { PrismaClient } from '@prisma/client';
import { drizzle } from 'drizzle-orm/node-postgres';
import { sql } from 'drizzle-orm';
import knexLib from 'knex';
import { MongoClient } from 'mongodb';
import mongoose from 'mongoose';
import { execa } from 'execa';
import { $ } from 'zx';
import got from 'got';
import { request as undiciRequest, fetch as undiciFetch } from 'undici';
import fetchNode from 'node-fetch';
import axios from 'axios';
import { readFile } from 'fs/promises';
import ejs from 'ejs';
import pug from 'pug';
import Handlebars from 'handlebars';
import libxml from 'libxmljs2';
import { parseString } from 'xml2js';
import pino from 'pino';
import winston from 'winston';

const app = express();
const pool = new Pool();
const sequelize = new Sequelize('sqlite::memory:');
const ds = new DataSource({ type: 'sqlite', database: ':memory:' });
const prisma = new PrismaClient();
const db = drizzle(pool);
const knex = knexLib({ client: 'pg' });
const sqlite = new Database(':memory:');
const logger = pino();
const wlog = winston.createLogger({});
const Users = mongoose.model('User', new mongoose.Schema({ name: String }));

app.post('/sql', async (req, res) => {
  const q = req.body.q as string;
  await pool.query(`SELECT * FROM t WHERE a = '${q}'`); // EXPECT: SQL_INJ
  const conn = await mysql.createConnection({});
  await conn.execute(`SELECT * FROM t WHERE a = '${q}'`); // EXPECT: SQL_INJ
  sqlite.prepare(`SELECT * FROM t WHERE a = '${q}'`).all(); // EXPECT: SQL_INJ
  await sequelize.query(`SELECT * FROM t WHERE a = '${q}'`); // EXPECT: SQL_INJ
  await ds.query(`SELECT * FROM t WHERE a = '${q}'`); // EXPECT: SQL_INJ
  await ds.manager.createQueryBuilder().select('x').where(`a = '${q}'`).getMany(); // EXPECT: SQL_INJ
  await prisma.$queryRawUnsafe(`SELECT * FROM t WHERE a = '${q}'`); // EXPECT: SQL_INJ
  await db.execute(sql.raw(`SELECT * FROM t WHERE a = '${q}'`)); // EXPECT: SQL_INJ
  await knex.raw(`SELECT * FROM t WHERE a = '${q}'`); // EXPECT: SQL_INJ
  await knex('t').whereRaw(`a = '${q}'`); // EXPECT: SQL_INJ
  res.end();
});
app.post('/sql-safe', async (req, res) => {
  const q = req.body.q as string;
  await pool.query('SELECT * FROM t WHERE a = $1', [q]);
  sqlite.prepare('SELECT * FROM t WHERE a = ?').all(q);
  await prisma.$queryRaw`SELECT * FROM t WHERE a = ${q}`;
  await knex.raw('SELECT * FROM t WHERE a = ?', [q]);
  await sequelize.query('SELECT * FROM t WHERE a = :q', { replacements: { q } });
  res.end();
});

app.post('/nosql', async (req, res) => {
  const client = new MongoClient('mongodb://localhost');
  await client.db('x').collection('u').findOne({ name: req.body.name }); // EXPECT: NOSQL_INJ
  await Users.find({ name: req.body.name }); // EXPECT: NOSQL_INJ
  res.end();
});
app.post('/nosql-safe', async (req, res) => {
  await Users.find({ name: String(req.body.name) });
  res.end();
});

app.post('/cmd', async (req, res) => {
  await execa(req.body.cmd); // EXPECT: CMD_INJ
  await $`ls ${req.body.dir}`; // zx quotes every interpolation: not injectable
  res.end();
});

app.get('/ssrf', async (req, res) => {
  const u = req.query.u as string;
  await got(u); // EXPECT: SSRF
  await undiciRequest(u); // EXPECT: SSRF
  await undiciFetch(u); // EXPECT: SSRF
  await fetchNode(u); // EXPECT: SSRF
  await axios.get(u); // EXPECT: SSRF
  res.end();
});

app.get('/file', async (req, res) => {
  res.send(await readFile(req.query.f as string, 'utf8')); // EXPECT: PATH_TRAVERSAL
});

app.post('/tpl', (req, res) => {
  res.send(ejs.render(req.body.tpl)); // EXPECT: CODE_INJECTION
  res.send(pug.render(req.body.tpl)); // EXPECT: CODE_INJECTION
  res.send(Handlebars.compile(req.body.tpl)({})); // EXPECT: CODE_INJECTION
});

app.post('/xml', (req, res) => {
  libxml.parseXml(req.body.xml, { noent: true }); // EXPECT: XXE
  res.end();
});

app.post('/login', (req, res) => {
  logger.info(req.body); // EXPECT: LOG_SENSITIVE_DATA
  wlog.info(JSON.stringify(req.body)); // EXPECT: LOG_SENSITIVE_DATA
  const password = req.body.password;
  logger.info({ user: req.body.user, password }); // EXPECT: LOG_SENSITIVE_DATA
  res.end();
});

// A plain data shape named like a request is not HTTP input (declared in this file, never called from a route here).
interface RetryRequest { url: string; runId: string }
export async function retryClient(request: RetryRequest) {
  const { url } = request;
  return fetchNode(url);
}
import { exec as sh, exec } from 'child_process';
interface Shape { body: { x: string } }
export function typedShapeWithBody(req: Shape) { exec(req.body.x); } // EXPECT: CMD_INJ
type Authed = express.Request & { user: string };
export function intersectionType(req: Authed) { exec(req.body.x); } // EXPECT: CMD_INJ
