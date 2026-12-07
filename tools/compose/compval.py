"""Value-flow composition: literal/callback x carrier x carrier x sink (cert callback, hardcoded credential).
usage: compval.py OUTDIR [seed]; score with compvscore.py"""
import itertools, json, os, random, sys

out = sys.argv[1]
rnd = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
os.makedirs(out, exist_ok=True)
NAMES = "alpha bravo cursor delta ember flux gamma harbor ivory jolt kelp lumen mango nectar orbit prism quartz raven sable tundra".split()
nm = lambda: rnd.choice(NAMES) + str(rnd.randint(1, 99))
T = {"cert": "Func<HttpRequestMessage, X509Certificate2?, X509Chain?, SslPolicyErrors, bool>", "cred": "string"}


# carriers: (cur, nxt, type) -> (stmts, members)
def v1(a, b, t):
    return [f'var {b} = {a};'], []
def v2(a, b, t):
    c = nm()
    return [f'{t} {b};', f'var {c} = {rnd.randint(1, 9)};', f'switch ({c}) {{ case 1: {b} = {a}; break; default: {b} = {a}; break; }}'], []
def v3(a, b, t):
    return [f'var {b} = Environment.TickCount > 0 ? {a} : {a};'], []
def v4(a, b, t):
    f = "_f" + nm()
    return [f'{f} = {a};', f'var {b} = {f};'], [f'    private {t} {f};']
def v5(a, b, t):
    h = "Pass" + nm()
    return [f'var {b} = {h}({a});'], [f'    private static {t} {h}({t} x) {{ return x; }}']
def v6(a, b, t):
    s = "S" + nm()
    return [f'var {b} = new {s} {{ V = {a} }}.V;'], [f'    private sealed class {s} {{ public {t} V {{ get; set; }} }}']
def v7(a, b, t):
    return [f'var ({b}, _) = ({a}, 1);'], []
def v8(a, b, t):
    return [f'{t} {b} = {a};'], []
def v9(a, b, t):
    l = nm()
    return [f'var {l} = new List<{t}>();', f'{l}.Add({a});', f'var {b} = {l}[0];'], []
def v10(a, b, t):
    return [f'var {b} = Choose({a}, {a});'], [f'    private static {t} Choose({t} p, {t} q) => p ?? q;']

CAR = {"V1": v1, "V2": v2, "V3": v3, "V4": v4, "V5": v5, "V6": v6, "V7": v7, "V8": v8, "V9": v9, "V10": v10}

BAD = {"cert": "(m, c, ch, e) => true", "cred": '"Sup3rS3cret!x9"'}
GOOD = {"cert": "(m, c, ch, e) => e == SslPolicyErrors.None", "cred": 'Environment.GetEnvironmentVariable("DB_PASS")'}
SINK = {"cert": lambda v: [f'h.ServerCertificateCustomValidationCallback = {v};'],
        "cred": lambda v: [f'var bld = new NpgsqlConnectionStringBuilder {{ Host = "db", Username = "app", Password = {v} }};', 'return bld.ConnectionString;']}
RULE = {"cert": "CERT_VALIDATION_DISABLED", "cred": "HARDCODED_SECRET"}
PRE = '''using System; using System.Collections.Generic; using System.Net.Http; using System.Net.Security;
using System.Security.Cryptography.X509Certificates; using Npgsql;
'''

files, meta = [], []
pid = 0
for cls in ("cert", "cred"):
    t = T[cls]
    probes = list(itertools.product(CAR, CAR))
    code = [PRE]
    cnt = 0
    for rep in range(2):
        for (k1, k2) in probes:
            for twin in (False, True):
                pid += 1
                cn = f"V{pid}"
                src = (GOOD if twin else BAD)[cls]
                stmts, mem = [], []
                cur = nm()
                layout = ["inline", "ctor", "static", "local"][(pid // 2 + rep) % 4]
                stmts.append(f'{t} {cur} = {src};')
                if twin and rnd.random() < 0.5:
                    pass
                for k in (k1, k2):
                    nx = nm()
                    s, m = CAR[k](cur, nx, t)
                    stmts += s; mem += m; cur = nx
                sink = SINK[cls](cur)
                ret = "void" if cls == "cert" else "string"
                if layout == "ctor" and cls == "cert":
                    body = [f'    public {cn}(HttpClientHandler h)', '    {'] + ['        ' + l for l in stmts + sink] + ['    }']
                elif layout == "static":
                    body = [f'    public static {ret} Go({"HttpClientHandler h" if cls == "cert" else ""})', '    {'] + ['        ' + l for l in stmts + sink] + ['    }']
                elif layout == "local":
                    body = [f'    public {ret} Go({"HttpClientHandler h" if cls == "cert" else ""})', '    {', f'        {ret} Inner({"HttpClientHandler h" if cls == "cert" else ""})', '        {'] + ['            ' + l for l in stmts + sink] + ['        }', f'        {"" if ret == "void" else "return "}Inner({"h" if cls == "cert" else ""});', '    }']
                else:
                    body = [f'    public {ret} Go({"HttpClientHandler h" if cls == "cert" else ""})', '    {'] + ['        ' + l for l in stmts + sink] + ['    }']
                code += [f'public class {cn}', '{'] + mem + body + ['}', '']
                meta.append({"id": cn, "cls": cls, "pair": f"{k1}>{k2}", "twin": twin, "layout": layout, "file": f"val_{cls}.cs"})
    open(os.path.join(out, f"val_{cls}.cs"), "w", encoding="utf-8").write("\n".join(code))
json.dump(meta, open(os.path.join(out, "manifest.json"), "w"))
print(len(meta), "probes")
