// FIXTURE-RULES: SQL_INJ
import express from 'express';
import format from 'pg-format';
import { Pool } from 'pg';
import { to as copyTo } from 'pg-copy-streams';
import { DataSource } from 'typeorm';
import { sql } from 'drizzle-orm';

const pool = new Pool();
const ds = new DataSource({ type: 'postgres' });
const app = express();

// generic type argument after `await`: the call must still be read as pool.query
app.get('/generic', async (req, res) => {
  const term = String(req.query.q ?? '');
  const r = await pool.query<Row>("SELECT id FROM p WHERE t ILIKE '%" + term + "%'", []); // EXPECT: SQL_INJ
  res.json(r.rows);
});

// pg-format: %I / %L escape, %s splices
app.get('/fmt-safe', async (req, res) => {
  const text = format('SELECT * FROM %I.%I WHERE %I = %L LIMIT %s', req.params.s, req.params.t, req.query.c, req.query.v, Math.min(Number(req.query.n), 100));
  res.json((await pool.query(text)).rows);
});
app.get('/fmt-raw', async (req, res) => {
  const text = format('SELECT * FROM docs WHERE id = %L ORDER BY %s', req.query.id, req.query.order);
  res.json((await pool.query(text)).rows); // EXPECT: SQL_INJ
});

// statements without a DML keyword
app.get('/set', async (req, res) => {
  const tenant = req.headers['x-tenant'];
  await pool.query(`SET LOCAL search_path TO ${tenant}, public`); // EXPECT: SQL_INJ
  await pool.query(format('SET LOCAL search_path TO %I', tenant));
  res.end();
});
app.get('/copy', async (req, res) => {
  const stream = pool.query(copyTo(`COPY (SELECT * FROM ${req.query.t}) TO STDOUT`)); // EXPECT: SQL_INJ
  res.end();
});

// TypeORM builder held in a local
app.get('/qb', async (req, res) => {
  const qb = ds.getRepository(Row).createQueryBuilder('v').where('v.a = :a', { a: 1 });
  qb.andWhere(`v.make = '${req.query.make}'`); // EXPECT: SQL_INJ
  qb.andWhere('v.model = :m', { m: req.query.model });
  res.json(await qb.getMany());
});

// drizzle sql.raw
app.get('/drizzle', async (req, res) => {
  const dept = String(req.query.d);
  const where = sql`level >= ${Number(req.query.l)} AND ${sql.raw(`department = '${dept}'`)}`; // EXPECT: SQL_INJ
  res.json(where);
});
