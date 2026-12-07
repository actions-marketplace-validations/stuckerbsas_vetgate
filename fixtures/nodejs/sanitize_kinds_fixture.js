// FIXTURE-RULES: CMD_INJ, SQL_INJ, PATH_TRAVERSAL, SSRF, OPEN_REDIRECT, XSS_RAW_HTML
// A sanitizer only cleans the kind of sink it is made for (wrong-context lines must still report).
const express = require('express');
const path = require('path');
const fs = require('fs');
const { exec } = require('child_process');
const escapeHtml = require('escape-html');
const shellQuote = require('shell-quote');
const mysql = require('mysql2');
const { Pool } = require('pg');
const app = express();
const pool = new Pool();

app.get('/w1', (req, res) => { exec('ls ' + escapeHtml(req.query.d)); res.end(); }); // EXPECT: CMD_INJ
app.get('/w2', async (req, res) => { res.json(await pool.query(`select * from t where n = '${escapeHtml(req.query.n)}'`)); }); // EXPECT: SQL_INJ
app.get('/w3', (req, res) => { res.send(fs.readFileSync(escapeHtml(req.query.f))); }); // EXPECT: PATH_TRAVERSAL
app.get('/w4', (req, res) => { exec('cat ' + path.basename(req.query.f)); res.end(); }); // EXPECT: CMD_INJ
app.get('/w5', async (req, res) => { res.json(await pool.query(`select * from t where n = '${path.basename(req.query.n)}'`)); }); // EXPECT: SQL_INJ
app.get('/w6', (req, res) => { res.send('<p>' + path.basename(req.query.n) + '</p>'); }); // EXPECT: XSS_RAW_HTML
app.get('/w7', async (req, res) => { res.json(await pool.query(`select * from t where n = '${encodeURIComponent(req.query.n)}'`)); }); // EXPECT: SQL_INJ
app.get('/w8', (req, res) => { exec('echo ' + encodeURIComponent(req.query.n)); res.end(); }); // EXPECT: CMD_INJ
app.get('/w9', async (req, res) => { res.json(await pool.query(`select * from t where n = '${shellQuote.quote([req.query.n])}'`)); }); // EXPECT: SQL_INJ

app.get('/s1', (req, res) => { exec(shellQuote.quote(['ls', req.query.d])); res.end(); });
app.get('/s2', async (req, res) => { res.json(await pool.query(`select * from t where n = ${mysql.escape(req.query.n)}`)); });
app.get('/s3', (req, res) => { res.send(fs.readFileSync(path.join('/data', path.basename(req.query.f)))); });
app.get('/s4', (req, res) => { res.send('<p>' + escapeHtml(req.query.n) + '</p>'); });
app.get('/s5', (req, res) => { res.redirect('/x?next=' + encodeURIComponent(req.query.n)); });
app.get('/s6', (req, res) => { res.send(fs.readFileSync('/data/' + encodeURIComponent(req.query.f))); });
