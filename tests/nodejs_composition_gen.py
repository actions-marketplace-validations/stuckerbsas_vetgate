"""Composition generator: source x carrier x carrier x sink, safe twins (control at a random point of the chain),
wrong-control twins and plain vulnerable probes. Usage: gen.py <regex|path> <outdir> <seed> <n>"""
import json, random, sys, os
from pathlib import Path

SOURCES = [
    ("req.query.v", ""),
    ("req.body.v", ""),
    ("req.params.v", ""),
    ("String(req.query.v)", ""),
]
DESTRUCT_SRC = "const { v } = req.query;"

class Chain:
    def __init__(self):
        self.n = 0
        self.top = []      # module-level declarations
        self.pre = []      # statements inside the work function
        self.imports = set()
    def fresh(self, p="t"):
        self.n += 1
        return f"{p}{self.n}"

# ---- carriers: (chain, expr) -> expr
def c_direct(ch, e): return e
def c_object(ch, e):
    n = ch.fresh("o"); ch.pre.append(f"const {n} = {{ field: {e}, other: 1 }};"); return f"{n}.field"
def c_array(ch, e):
    n = ch.fresh("a"); ch.pre.append(f"const {n} = [{e}, 'x'];"); return f"{n}[0]"
def c_map(ch, e):
    n = ch.fresh("m"); ch.pre.append(f"const {n} = new Map(); {n}.set('k', {e});"); return f"{n}.get('k')"
def c_helper(ch, e):
    n = ch.fresh("pass"); ch.top.append(f"function {n}(x) {{ return x; }}"); return f"{n}({e})"
def c_destruct(ch, e):
    n = ch.fresh("d"); ch.pre.append(f"const {{ val: {n} }} = {{ val: {e} }};"); return n
def c_template(ch, e):
    n = ch.fresh("s"); ch.pre.append(f"const {n} = `${{{e}}}`;"); return n
def c_callback(ch, e):
    return f"[{e}].map((z) => z)[0]"
def c_closure(ch, e):
    n = ch.fresh("get"); ch.pre.append(f"const {n} = () => {e};"); return f"{n}()"
def c_field_assign(ch, e):
    n = ch.fresh("r"); ch.pre.append(f"const {n} = {{}}; {n}.slot = {e};"); return f"{n}.slot"
def c_ternary(ch, e):
    n = ch.fresh("q"); ch.pre.append(f"const {n} = {e} ? {e} : 'x';"); return n
CARRIERS = [c_direct, c_object, c_array, c_map, c_helper, c_destruct, c_template, c_callback, c_closure, c_field_assign]

# ---- regex controls
ESC_BODY = "return s.replace(/[.*+?^${}()|[\\]\\\\]/g, '\\\\$&');"
def rx_esc_helper(ch, e):
    n = ch.fresh("quoteIt"); ch.top.append(f"function {n}(s) {{ {ESC_BODY} }}"); return f"{n}({e})"
def rx_esc_lodash(ch, e):
    ch.imports.add("const _ = require('lodash');"); return f"_.escapeRegExp({e})"
def rx_esc_pkg(ch, e):
    ch.imports.add("const escapeStringRegexp = require('escape-string-regexp');"); return f"escapeStringRegexp({e})"
def rx_esc_native(ch, e): return f"RegExp.escape({e})"
def rx_map_pick(ch, e):
    ch.top.append("const PATTERNS = { a: 'foo.*', b: 'bar[0-9]+' };"); return f"PATTERNS[{e}] || 'foo'"
def rx_enum(ch, e):
    ch.imports.add("const { z } = require('zod');"); return f"z.enum(['alpha', 'beta']).parse({e})"
def rx_allow(ch, e):
    n = ch.fresh("w"); ch.top.append("const ALLOWED = new Set(['alpha', 'beta']);"); ch.pre.append(f"const {n} = {e}; if (!ALLOWED.has({n})) {{ throw new Error('bad'); }}"); return n
def rx_anchored(ch, e):
    n = ch.fresh("w"); ch.pre.append(f"const {n} = {e}; if (!/^[a-z0-9_]+$/.test({n})) {{ throw new Error('bad'); }}"); return n
def rx_int(ch, e): return f"parseInt({e}, 10)"

def rx_esc_const(ch, e):
    ch.top.append("const META_RE = /[.*+?^${}()|[%s]%s%s]/g;" % (chr(92), chr(92), chr(92)))
    n = ch.fresh("quoteC"); ch.top.append("function %s(s) { return s.replace(META_RE, '%s%s$&'); }" % (n, chr(92), chr(92))); return f"{n}({e})"
def rx_uuid(ch, e):
    ch.imports.add("const { z } = require('zod');"); return f"z.string().uuid().parse({e})"
def rx_re2(ch, e):
    ch.imports.add("const RE2 = require('re2');"); ch.top.append("const RegExp = RE2;"); return e
def rx_wrong_const_noop(ch, e):
    ch.top.append("const TRIM_RE = /[ ]+/g;")
    n = ch.fresh("tidy"); ch.top.append("function %s(s) { return s.replace(TRIM_RE, ' '); }" % n); return f"{n}({e})"
RX_SAFE = [rx_esc_const, rx_uuid, rx_esc_helper, rx_esc_lodash, rx_esc_pkg, rx_esc_native, rx_map_pick, rx_enum, rx_allow, rx_anchored, rx_int]

def rx_wrong_html(ch, e):
    ch.imports.add("const escapeHtml = require('escape-html');"); return f"escapeHtml({e})"
def rx_wrong_uri(ch, e): return f"encodeURIComponent({e})"
def rx_wrong_trim(ch, e): return f"String({e}).trim().toLowerCase()"
def rx_wrong_helper_noop(ch, e):
    n = ch.fresh("escapeRx"); ch.top.append(f"function {n}(s) {{ return s.trim(); }}"); return f"{n}({e})"
def rx_wrong_html_helper(ch, e):
    n = ch.fresh("encodeText"); ch.top.append(f"function {n}(s) {{ return s.replace(/[<>&\"']/g, (c) => '&#' + c.charCodeAt(0) + ';'); }}"); return f"{n}({e})"
def rx_wrong_len(ch, e): return f"String({e}).slice(0, 20)"   # length cap alone: low at most (documented), counted as 'weak'
RX_WRONG = [rx_wrong_const_noop, rx_wrong_html, rx_wrong_uri, rx_wrong_trim, rx_wrong_helper_noop, rx_wrong_html_helper]
RX_WEAK = [rx_wrong_len]

def rx_sink(ch, e, k):
    if k == 0: return f"const re = new RegExp({e}); out = re.test('abc');"
    if k == 1: return f"const re = RegExp({e}); out = re.test('abc');"
    if k == 2: return f"out = 'some subject'.match({e});"
    if k == 3: return f"out = 'some subject'.search({e});"
    return f"const re = new RegExp('^' + {e} + '$', 'i'); out = re.test('abc');"
RX_SINKS = 5
RX_RULE = "REGEX_INJECTION"

# ---- path controls (ROOT = '/srv/data')
def p_resolve_check(ch, e):
    n = ch.fresh("abs"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.pre.append(f"const {n} = path.resolve(ROOT, String({e})); if (!{n}.startsWith(ROOT + path.sep)) {{ throw new Error('bad'); }}"); return n
def p_relative_check(ch, e):
    n = ch.fresh("abs"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.pre.append(f"const {n} = path.resolve(ROOT, String({e})); const rel = path.relative(ROOT, {n}); if (rel.startsWith('..') || path.isAbsolute(rel)) {{ throw new Error('bad'); }}"); return n
def p_helper_returns(ch, e):
    n = ch.fresh("safeJoin"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.top.append(f"function {n}(name) {{ const full = path.resolve(ROOT, name); if (!full.startsWith(ROOT + path.sep)) {{ throw new Error('bad'); }} return full; }}"); return f"{n}(String({e}))"
def p_helper_bool(ch, e):
    n = ch.fresh("abs"); h = ch.fresh("isInside"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.top.append(f"function {h}(p) {{ return p.startsWith(ROOT + path.sep); }}")
    ch.pre.append(f"const {n} = path.resolve(ROOT, String({e})); if (!{h}({n})) {{ throw new Error('bad'); }}"); return n
def p_helper_throws(ch, e):
    n = ch.fresh("abs"); h = ch.fresh("assertInside"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.top.append(f"function {h}(p) {{ if (!p.startsWith(ROOT + path.sep)) {{ throw new Error('bad'); }} }}")
    ch.pre.append(f"const {n} = path.resolve(ROOT, String({e})); {h}({n});"); return n
def p_basename(ch, e):
    ch.top.append("const ROOT = '/srv/data';"); return f"path.join(ROOT, path.basename(String({e})))"
def p_regex_name(ch, e):
    n = ch.fresh("nm"); ch.pre.append(f"const {n} = String({e}); if (!/^[A-Za-z0-9_-]+$/.test({n})) {{ throw new Error('bad'); }}"); ch.top.append("const ROOT = '/srv/data';"); return f"path.join(ROOT, {n})"
def p_allow_set(ch, e):
    n = ch.fresh("nm"); ch.top.append("const FILES = new Set(['a.txt', 'b.txt']); const ROOT = '/srv/data';")
    ch.pre.append(f"const {n} = String({e}); if (!FILES.has({n})) {{ throw new Error('bad'); }}"); return f"path.join(ROOT, {n})"
def p_const_map(ch, e):
    ch.top.append("const TABLE = { a: '/srv/data/a.txt', b: '/srv/data/b.txt' };"); return f"TABLE[{e}]"
def p_numeric(ch, e): 
    ch.top.append("const ROOT = '/srv/data';"); return f"path.join(ROOT, `${{parseInt({e}, 10)}}.json`)"
def p_realpath(ch, e):
    n = ch.fresh("real"); ch.top.append("const ROOT = fs.realpathSync('/srv/data');")
    ch.pre.append(f"const {n} = fs.realpathSync(path.resolve(ROOT, String({e}))); if (!{n}.startsWith(ROOT + path.sep)) {{ throw new Error('bad'); }}"); return n
def p_enum(ch, e):
    ch.imports.add("const { z } = require('zod');"); ch.top.append("const ROOT = '/srv/data';"); return f"path.join(ROOT, z.enum(['a.txt', 'b.txt']).parse({e}))"

def p_helper_null(ch, e):
    n = ch.fresh("locate"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.top.append("function %s(b) { const c = path.resolve(ROOT, b); const prefix = ROOT + path.sep; if (!c.startsWith(prefix)) { return null; } return c; }" % n)
    t = ch.fresh("tgt"); ch.pre.append(f"const {t} = {n}(String({e})); if ({t} === null) {{ throw new Error('bad'); }}"); return t
def p_prefix_const(ch, e):
    n = ch.fresh("abs"); ch.top.append("const ROOT = path.resolve('/srv/data'); const PREFIX = ROOT + path.sep;")
    ch.pre.append(f"const {n} = path.resolve(ROOT, String({e})); if (!{n}.startsWith(PREFIX)) {{ throw new Error('bad'); }}"); return n
def p_uuid(ch, e):
    ch.imports.add("const { z } = require('zod');"); ch.top.append("const ROOT = '/srv/data';"); return f"path.join(ROOT, `${{z.string().uuid().parse({e})}}.json`)"
def p_db_record(ch, e):
    ch.top.append("const DB = { a: { file: '/srv/data/a.txt' } };"); return f"DB[String({e})].file"
def p_stored_checked(ch, e):
    n = ch.fresh("abs"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.pre.append(f"const {n} = path.resolve(ROOT, String({e})); if (!{n}.startsWith(ROOT + path.sep)) {{ throw new Error('bad'); }} const box = {{ p: {n} }};"); return "box.p"
PATH_SAFE = [p_helper_null, p_prefix_const, p_uuid, p_db_record, p_stored_checked, p_resolve_check, p_relative_check, p_helper_returns, p_helper_bool, p_helper_throws, p_basename, p_regex_name, p_allow_set, p_const_map, p_numeric, p_realpath, p_enum]

def pw_bare_startswith(ch, e):
    n = ch.fresh("abs"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.pre.append(f"const {n} = path.resolve(ROOT, String({e})); if (!{n}.startsWith(ROOT)) {{ throw new Error('bad'); }}"); return n
def pw_unresolved_check(ch, e):
    n = ch.fresh("nm"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.pre.append(f"const {n} = String({e}); if (!{n}.startsWith(ROOT + path.sep)) {{ throw new Error('bad'); }}"); return f"path.join(ROOT, {n})"
def pw_relative_unresolved(ch, e):
    n = ch.fresh("nm"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.pre.append(f"const {n} = String({e}); const rel = path.relative(ROOT, {n}); if (rel.startsWith('..')) {{ throw new Error('bad'); }}"); return f"path.join(ROOT, {n})"
def pw_normalize(ch, e):
    ch.top.append("const ROOT = '/srv/data';"); return f"path.join(ROOT, path.normalize(String({e})))"
def pw_uri(ch, e):
    ch.top.append("const ROOT = '/srv/data';"); return f"path.join(ROOT, encodeURI(String({e})))"
def pw_replace_once(ch, e):
    ch.top.append("const ROOT = '/srv/data';"); return f"path.join(ROOT, String({e}).replace('../', ''))"
def pw_check_wrong_var(ch, e):
    n = ch.fresh("abs"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.pre.append(f"const {n} = path.resolve(ROOT, String({e})); if (!ROOT.startsWith(ROOT + path.sep)) {{ throw new Error('bad'); }}"); return n
def pw_join_only(ch, e):
    ch.top.append("const ROOT = '/srv/data';"); return f"path.join(ROOT, String({e}))"

def pw_prefix_const_bare(ch, e):
    n = ch.fresh("abs"); ch.top.append("const ROOT = path.resolve('/srv/data'); const PREFIX = ROOT;")
    ch.pre.append(f"const {n} = path.resolve(ROOT, String({e})); if (!{n}.startsWith(PREFIX)) {{ throw new Error('bad'); }}"); return n
def pw_helper_null_bare(ch, e):
    n = ch.fresh("locate"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.top.append("function %s(b) { const c = path.resolve(ROOT, b); const prefix = ROOT; if (!c.startsWith(prefix)) { return null; } return c; }" % n)
    t = ch.fresh("tgt"); ch.pre.append(f"const {t} = {n}(String({e})); if ({t} === null) {{ throw new Error('bad'); }}"); return t
def pw_helper_noop(ch, e):
    n = ch.fresh("locate"); ch.top.append("const ROOT = path.resolve('/srv/data');")
    ch.top.append("function %s(b) { return path.resolve(ROOT, b); }" % n); return f"{n}(String({e}))"
PATH_WRONG = [pw_prefix_const_bare, pw_helper_null_bare, pw_helper_noop, pw_bare_startswith, pw_unresolved_check, pw_relative_unresolved, pw_normalize, pw_uri, pw_replace_once, pw_check_wrong_var, pw_join_only]

def path_sink(ch, e, k):
    ch.imports.add("const fs = require('fs');")
    if k == 0: return f"out = fs.readFileSync({e});"
    if k == 1: return f"out = fs.createReadStream({e});"
    if k == 2: return f"fs.unlinkSync({e});"
    if k == 3: return f"fs.writeFileSync({e}, 'x');"
    return f"res.sendFile({e});"
PATH_SINKS = 5
PATH_RULE = "PATH_TRAVERSAL"

def build(kind, rng, idx):
    ch = Chain()
    safe_set, wrong_set, sink_fn, nsinks, rule = (RX_SAFE, RX_WRONG, rx_sink, RX_SINKS, RX_RULE) if kind == "regex" else (PATH_SAFE, PATH_WRONG, path_sink, PATH_SINKS, PATH_RULE)
    mode = rng.choice(["safe", "safe", "wrong", "vuln"])
    layout = rng.choice(["inline", "helper", "method", "closure", "module", "tsinline", "tshelper"])
    ts = layout.startswith("ts")
    c1, c2 = rng.choice(CARRIERS), rng.choice(CARRIERS)
    steps = [c1, c2]
    ctrl = None
    if mode == "safe": ctrl = rng.choice(safe_set)
    elif mode == "wrong": ctrl = rng.choice(wrong_set)
    pos = rng.randint(0, 2)   # control before c1 / between / after c2
    ch.imports.add("const path = require('path');")
    src_i = rng.randrange(len(SOURCES))
    use_destruct = rng.random() < 0.25
    layout_base = "helper" if layout in {"helper", "tshelper"} else layout
    if layout_base in {"helper", "method", "closure"}:
        e = "input"
    elif layout_base == "module":
        ch.pre.append("const raw = req.query.v;"); e = "raw"
    else:
        if use_destruct:
            ch.pre.append(DESTRUCT_SRC); e = "v"
        else:
            e = SOURCES[src_i][0]
    seq = []
    for i in range(3):
        if i == pos and ctrl: seq.append(("ctrl", ctrl))
        if i < 2: seq.append(("car", steps[i]))
    if pos == 2 and ctrl and ("ctrl", ctrl) not in seq: seq.append(("ctrl", ctrl))
    for _, f in seq:
        e = f(ch, e)
    sink = sink_fn(ch, e, rng.randrange(nsinks))
    body = "\n  ".join(ch.pre + ["let out;", sink, "return out;"])
    arg_src = SOURCES[src_i][0] if not use_destruct else "req.query.v"
    t = ": any" if ts else ""
    ts_s = ": string" if ts else ""
    head = "\n".join(sorted(ch.imports)) + "\nconst express = require('express');\nconst app = express();\n" + "\n".join(ch.top) + "\n"
    if layout_base == "inline" or layout_base == "module" and False:
        code = head + f"app.get('/x', (req{t}, res{t}) => {{\n  {body}\n}});\n"
    elif layout_base == "module":
        code = head + f"function work(req{t}, res{t}) {{\n  {body}\n}}\napp.get('/x', (req{t}, res{t}) => {{ work(req, res); res.end(); }});\n"
    elif layout_base == "helper":
        code = head + f"function work(input{ts_s}, res{t}) {{\n  {body}\n}}\napp.get('/x', (req{t}, res{t}) => {{ work({arg_src}, res); res.end(); }});\n"
    elif layout_base == "method":
        code = head + f"class Svc {{\n  run(input{ts_s}, res{t}) {{\n  {body}\n  }}\n}}\napp.get('/x', (req{t}, res{t}) => {{ new Svc().run({arg_src}, res); res.end(); }});\n"
    elif layout_base == "closure":
        code = head + f"app.get('/x', (req{t}, res{t}) => {{\n  const run = (input{ts_s}) => {{\n  {body}\n  }};\n  run({arg_src});\n  res.end();\n}});\n"
    else:
        code = head + f"app.get('/x', (req{t}, res{t}) => {{\n  {body}\n}});\n"
    if ts: code = code.replace("const path = require('path');", "import * as path from 'path';").replace("const express = require('express');", "import express from 'express';")
    # res must exist for sendFile in inline layouts (it does) ; helpers get res
    weak = ctrl in RX_WEAK if kind == "regex" else False
    name = f"{kind}_{idx:04d}_{mode}_{layout}.{'ts' if ts else 'js'}"
    meta = dict(name=name, mode=mode, layout=layout, c1=c1.__name__, c2=c2.__name__, ctrl=ctrl.__name__ if ctrl else None, pos=pos, rule=rule)
    return name, code, meta

if __name__ == "__main__":
    kind, outdir, seed, n = sys.argv[1], Path(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])
    outdir.mkdir(parents=True, exist_ok=True)
    rng = random.Random(seed)
    metas = []
    for i in range(n):
        name, code, meta = build(kind, rng, i)
        (outdir / name).write_text(code, encoding="utf-8")
        metas.append(meta)
    json.dump(metas, open(outdir / "meta.json", "w"))
    print(len(metas))
