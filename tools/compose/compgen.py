"""Composition generator: source x carrier x carrier x sink, class layouts varied, safe twin with a control at a random point.
usage: compgen.py OUTDIR [seed]   writes comp_<class>_<n>.cs files + manifest.json (probe -> class, pair, kind, line)"""
import itertools, json, os, random, sys

out = sys.argv[1]
seed = int(sys.argv[2]) if len(sys.argv) > 2 else 1
rnd = random.Random(seed)
os.makedirs(out, exist_ok=True)

NAMES = "alpha bravo cursor delta ember flux gamma harbor ivory jolt kelp lumen mango nectar orbit prism quartz raven sable tundra umber vortex willow xenon yonder zephyr".split()


def nm():
    return rnd.choice(NAMES) + str(rnd.randint(1, 99))


# carriers: (key, fn(cur, nxt) -> (stmts, members))
MODE = {"redirect": False}
def c1(a, b):
    if MODE["redirect"]:
        return [f'var {b} = {a} + " post";'], []
    return [f'var {b} = "pre " + {a} + " post";'], []
def c2(a, b):
    o = nm()
    return [f'var {o} = new Holder {{ Value = {a} }};', f'var {b} = {o}.Value;'], []
def c3(a, b):
    s = nm()
    if MODE["redirect"]:
        return [f'var {s} = new StringBuilder();', f'{s}.Append({a}).Append("?k=");', f'var {b} = {s}.ToString();'], []
    return [f'var {s} = new StringBuilder();', f'{s}.Append("k=").Append({a});', f'var {b} = {s}.ToString();'], []
def c4(a, b):
    l = nm()
    return [f'var {l} = new List<string>();', f'{l}.Add("x");', f'{l}.Add({a});', f'var {b} = string.Join(" ", {l});'], []
def c5(a, b):
    h = "Pass" + nm()
    return [f'var {b} = {h}({a});'], [f'    private static string {h}(string t) {{ var u = t; return u + ""; }}']
def c6(a, b):
    return [f'var {b} = {a};', f'if (string.IsNullOrEmpty({b})) {{ {b} = "d"; }}'], []
def c7(a, b):
    return [f'var {b} = {a}.Trim().ToLowerInvariant();'], []
def c8(a, b):
    return [f'var {b} = $"{{{a}}}";'], []
def c9(a, b):
    t = nm()
    return [f'var ({b}, {t}) = ({a}, 1);'], []
def c10(a, b):
    f = "_f" + nm()
    return [f'{f} = {a};', f'var {b} = {f};'], [f'    private static string {f};']

CARRIERS = {"C1": c1, "C2": c2, "C3": c3, "C4": c4, "C5": c5, "C6": c6, "C7": c7, "C8": c8, "C9": c9, "C10": c10}

# controls (real proofs per class): fn(var) -> stmts
CONTROLS = {
    "command": lambda v: [f'if (!Allowed.Contains({v})) {{ throw new ArgumentException("x"); }}'],
    "sql": lambda v: [f'if (!Allowed.Contains({v})) {{ throw new ArgumentException("x"); }}'],
    "redirect": lambda v: [f'if (!Url.IsLocalUrl({v})) {{ {v} = "/"; }}'],
    "redirect_manual": lambda v: [f'if (!{v}.StartsWith("/") || {v}.StartsWith("//") || {v}.StartsWith("/\\\\")) {{ {v} = "/"; }}'],
    "nosql": lambda v: [f'if (!Allowed.Contains({v})) {{ throw new ArgumentException("x"); }}'],
}

# sinks: fn(var) -> (stmts, uses_return)
ENC = ["HtmlEncoder.Default.Encode({v})", "System.Net.WebUtility.HtmlEncode({v})", "System.Web.HttpUtility.HtmlEncode({v})",
       "System.Web.HttpUtility.HtmlAttributeEncode({v})", "System.Text.Encodings.Web.UrlEncoder.Default.Encode({v})",
       "System.Text.Encodings.Web.JavaScriptEncoder.Default.Encode({v})"]
WRONG_XSS = ["Regex.Escape({v})", "{v}.Trim()", "{v}.Replace(\"'\", \"\")", "System.IO.Path.GetFileName({v})"]
WRONG_REGEX = ["System.Net.WebUtility.HtmlEncode({v})", "{v}.Trim()"]
CONTROLS["xss"] = lambda v: [f'{v} = ' + rnd.choice(ENC).format(v=v) + ';']
CONTROLS["regex"] = lambda v: [f'{v} = Regex.Escape({v});']
CONTROLS["xss_wrong"] = lambda v: [f'{v} = ' + rnd.choice(WRONG_XSS).format(v=v) + ';']
CONTROLS["regex_wrong"] = lambda v: [f'{v} = ' + rnd.choice(WRONG_REGEX).format(v=v) + ';']
SINKS = {
    "command": lambda v: [f'System.Diagnostics.Process.Start("tool", {v});'],
    "sql": lambda v: [f'db.Query<int>("SELECT id FROM t ORDER BY " + {v});'],
    "redirect": lambda v: [f'return Redirect({v});'],
    "nosql": lambda v: [f'var flt = BsonDocument.Parse("{{ name: \'" + {v} + "\' }}");', f'coll.Find(flt);'],
}

SINKS["xss"] = lambda v: [rnd.choice([f'return new ContentResult {{ Content = "<p>" + {v} + "</p>", ContentType = "text/html" }};',
                                      f'return new ContentResult {{ Content = new HtmlString("<b>" + {v} + "</b>").Value, ContentType = "text/html" }};'])]
SINKS["regex"] = lambda v: [rnd.choice([f'var rx = new Regex("^" + {v} + "$"); rx.IsMatch("x");', f'Regex.IsMatch("x", {v} + "$");'])]
ALIAS = {"xss": "redirect", "regex": "command"}
RET = {"command": "void", "sql": "void", "redirect": "IActionResult", "nosql": "void"}
AFTER = {"redirect": "", "command": "", "sql": "", "nosql": ""}

PRELUDE = '''using System;
using System.Collections.Generic;
using System.Data;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Dapper;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Hosting;
using MongoDB.Bson;
using MongoDB.Driver;

public class Holder { public string Value { get; set; } }
public class FormModel { public string Next { get; set; } }
public interface IJobQueue { Task<Job> DequeueAsync(CancellationToken ct); }
public class Job { public string Text { get; set; } }
public static class Cfg { public static readonly HashSet<string> Allowed = new() { "a", "b" }; }
'''


def chain(cls, c1k, c2k, twin, ctl_pos, entry_var, ckey=None):
    ckey = ckey or (cls + "_wrong" if twin == "wrong" else cls)
    twin = bool(twin)
    """returns (stmts, members, sink_stmt_index)"""
    stmts, members = [], []
    cur = entry_var
    steps = [("c", c1k), ("c", c2k)]
    for i, (_, key) in enumerate(steps):
        if twin and ctl_pos == i:
            stmts += CONTROLS[ckey](cur)
        nxt = nm()
        s, m = CARRIERS[key](cur, nxt)
        stmts += s
        members += m
        cur = nxt
    if twin and ctl_pos == 2:
        stmts += CONTROLS[ckey](cur)
    return stmts, members, cur


def build_probe(pid, cls, k1, k2, source, layout, twin):
    real, cls = cls, ALIAS.get(cls, cls)
    if real in ALIAS:
        MODE["redirect"] = False
    ctl_pos = rnd.randint(0, 2)
    ents = nm()
    ret = RET[cls]
    # chain placed in `body`; entry var ents holds the source value
    stmts, members, last = chain(real, k1, k2, twin, ctl_pos, ents, 'redirect_manual' if real == 'redirect' and (layout == 'nested' or source == 'lambda') else None)
    sink = SINKS[real](last)
    body_lines = stmts + sink
    deps = "IDbConnection db" if cls == "sql" else ""
    cparam = "IMongoCollection<BsonDocument> coll" if cls == "nosql" else ""
    helper_params = ", ".join(x for x in ["string " + ents, deps, cparam] if x)
    helper_args = ", ".join(x for x in [ents, "db" if cls == "sql" else "", "coll" if cls == "nosql" else ""] if x)
    ctl_base = "Controller" if cls == "redirect" or source in ("q", "form") else "object"
    cn = f"P{pid}"
    lines = []
    mem = list(members)
    # layout: where the chain lives
    if layout == "inline":
        chain_call = body_lines
        extra = []
    elif layout == "helper":
        hn = "Run" + nm()
        extra = [f'    private {ret} {hn}({helper_params})' if cls == "redirect" else f'    private static {ret} {hn}({helper_params})', '    {'] + ['        ' + l for l in body_lines] + ['    }']
        chain_call = [(f'return {hn}({helper_args});' if cls == "redirect" else f'{hn}({helper_args});')]
        if cls == "redirect":
            extra[0] = f'    private IActionResult {hn}({helper_params})'
    elif layout == "local":
        hn = "go" + nm()
        extra = []
        chain_call = [f'{ret if ret != "void" else "void"} {hn}({helper_params})', '{'] + ['    ' + l for l in body_lines] + ['}',
                      (f'return {hn}({helper_args});' if cls == "redirect" else f'{hn}({helper_args});')]
    else:  # nested
        nn = "Inner" + nm()
        extra = [f'    private sealed class {nn}', '    {'] + ([f'        public IActionResult Go({helper_params}) => throw null;'] if False else []) + [
            f'        public {ret} Go({helper_params})' if cls != "redirect" else f'        public IActionResult Go({helper_params})', '        {'] + ['            ' + (l.replace('return Redirect(', 'return new RedirectResult(') if cls == "redirect" else l) for l in body_lines] + ['        }', '    }']
        chain_call = [(f'return new {nn}().Go({helper_args});' if cls == "redirect" else f'new {nn}().Go({helper_args});')]
    # entry shell
    shell = []
    a = ents
    if source == "q":
        shell = [f'    [HttpGet("/{cn}")]', f'    public {ret} Handle([FromQuery] string raw{", IDbConnection db" if cls == "sql" else ""}{", IMongoCollection<BsonDocument> coll" if cls == "nosql" else ""})', '    {', f'        var {a} = raw;'] + ['        ' + l for l in chain_call] + (['        return Ok();'] if False else []) + ['    }']
        cls_head = f'public class {cn} : Controller'
    elif source == "form":
        shell = [f'    [HttpPost("/{cn}")]', f'    public {ret} Handle([FromForm] FormModel model{", IDbConnection db" if cls == "sql" else ""}{", IMongoCollection<BsonDocument> coll" if cls == "nosql" else ""})', '    {', f'        var {a} = model.Next;'] + ['        ' + l for l in chain_call] + ['    }']
        cls_head = f'public class {cn} : Controller'
    elif source == "lambda":
        pre = ["IDbConnection db"] if cls == "sql" else []
        pre += ["IMongoCollection<BsonDocument> coll"] if cls == "nosql" else []
        if cls == "redirect":
            shell = [f'    public static void Map(WebApplication app)', '    {', f'        app.MapGet("/{cn}", (string raw) =>', '        {', f'            var {a} = raw;'] + ['            ' + l for l in chain_call] + ['        });', '    }']
            # lambda cannot use Controller members: use Results
            shell = [l.replace('Redirect(', 'Results.Redirect(') for l in shell]
        else:
            shell = [f'    public static void Map(WebApplication app)', '    {', f'        app.MapGet("/{cn}", (string raw{"".join(", " + p for p in pre)}) =>', '        {', f'            var {a} = raw;'] + ['            ' + l for l in chain_call] + ['        });', '    }']
        cls_head = f'public static class {cn}'
        if layout in ("helper", "nested"):
            extra = [e.replace("private ", "private static ", 1) if e.startswith("    private ") and "static" not in e and "class" not in e else e for e in extra]
    else:  # queue worker
        shell = [f'    private readonly IJobQueue _queue;', f'    public {cn}(IJobQueue q) {{ _queue = q; }}',
                 '    protected override async Task ExecuteAsync(CancellationToken stoppingToken)', '    {', '        while (!stoppingToken.IsCancellationRequested)', '        {',
                 f'            var msg = await _queue.DequeueAsync(stoppingToken);', f'            var {a} = msg.Text;'] + [
                 '            ' + l for l in chain_call] + ['        }', '    }']
        if cls == "sql":
            shell = [l.replace("db.Query", "_db.Query") for l in shell]
            shell.insert(0, '    private readonly IDbConnection _db;')
        cls_head = f'public class {cn} : BackgroundService'
        # worker has no db/coll/redirect: adapt
    return cn, cls_head, mem, extra, shell


def render(cls, probes):
    txt = [PRELUDE]
    meta = []
    for (pid, k1, k2, source, layout, twin) in probes:
        if source == "queue" and cls == "redirect":
            source = "q"
        if source == "queue" and cls in ("sql", "nosql"):
            source = "q"  # workers have no db handle in this generator; keep queue for command only
        cn, head, mem, extra, shell = build_probe(pid, cls, k1, k2, source, layout, twin)
        txt.append(head)
        txt.append('{')
        txt.append('    private static readonly HashSet<string> Allowed = new() { "a", "b" };')
        txt += mem + shell + extra
        txt.append('}')
        txt.append('')
        meta.append({"id": cn, "cls": cls, "pair": f"{k1}>{k2}", "twin": twin is True, "source": source, "layout": layout})
    code = "\n".join(txt)
    return code, meta


SOURCES = {"xss": ["q", "form", "lambda"], "regex": ["q", "form", "lambda"], "command": ["q", "form", "lambda", "queue"], "sql": ["q", "form", "lambda"], "redirect": ["q", "form", "lambda"], "nosql": ["q", "form", "lambda"]}
LAYOUTS = ["inline", "helper", "local", "nested"]

allmeta = []
pid = 0
for cls in (os.environ.get("CLASSES") or "command,sql,redirect,nosql").split(","):
    MODE["redirect"] = cls == "redirect"
    probes = []
    pairs = list(itertools.product(CARRIERS, CARRIERS))  # 100 ordered pairs
    for rep in range(2):
        for i, (k1, k2) in enumerate(pairs):
            src = SOURCES[cls][(i + rep * 2) % len(SOURCES[cls])]
            lay = LAYOUTS[(i // 3 + rep) % 4]
            for twin in ((False, True, "wrong") if cls in ALIAS else (False, True)):
                pid += 1
                probes.append((pid, k1, k2, src, lay, twin))
    # one file per 20 probes
    for fi in range(0, len(probes), 20):
        code, meta = render(cls, probes[fi:fi + 20])
        fn = f"comp_{cls}_{fi // 20:02d}.cs"
        open(os.path.join(out, fn), "w", encoding="utf-8").write(code)
        for m in meta:
            m["file"] = fn
        allmeta += meta
json.dump(allmeta, open(os.path.join(out, "manifest.json"), "w"), indent=0)
print(len(allmeta), "probes")
