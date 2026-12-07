// FIXTURE-RULES: OPEN_REDIRECT, SQL_INJ, JWT_VALIDATION_DISABLED, MASS_ASSIGNMENT_ROLE, XSS_RAW_HTML, NOSQL_INJ
// FIXTURE-MIN-SEVERITY: medium
// Safe twins that must stay quiet at medium and above.
const express = require('express');
const mysql = require('mysql2');
const { escape } = require('sqlstring');
const jwtDecode = require('jwt-decode');
const escapeHtml = require('escape-html');
const app = express();
const pool = mysql.createPool({});

function localOnly(v) { if (!/^\/(?!\/)/.test(v)) { return '/'; } return v; }
app.get('/a', (req, res) => { res.redirect(localOnly(String(req.query.n))); });
app.get('/b', (req, res) => { pool.query(`select * from t where n = ${escape(req.query.n)}`); res.end(); });
function fromUrl() { const t = new URLSearchParams(window.location.search).get('t'); return jwtDecode(t).name; }
const apiClient = { create: (o) => o };
app.post('/d', (req, res) => { apiClient.create({ data: req.body }); res.end(); });
app.get('/e', (req, res) => { res.send('<p>' + escapeHtml(req.query.n) + '</p>'); });
module.exports = { fromUrl };
