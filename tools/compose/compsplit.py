"""Split-method composition: the value is stored (field / list / DTO / StringBuilder) by one action and rendered by another.
The escape / encoder is inserted at a random point (before the store, after the read) or is the wrong one for the sink.
usage: compsplit.py OUTDIR [seed]  -> same manifest format as compgen (scored by compscore.py)"""
import json, os, random, sys, itertools
sys.path.insert(0, os.path.dirname(__file__))
out = sys.argv[1]
rnd = random.Random(int(sys.argv[2]) if len(sys.argv) > 2 else 1)
os.makedirs(out, exist_ok=True)
NAMES = "alpha bravo cursor delta ember flux gamma harbor ivory jolt kelp lumen mango nectar orbit prism quartz raven sable".split()
nm = lambda: rnd.choice(NAMES) + str(rnd.randint(1, 99))
ENC = ["HtmlEncoder.Default.Encode({v})", "System.Net.WebUtility.HtmlEncode({v})", "System.Web.HttpUtility.HtmlEncode({v})",
       "System.Web.HttpUtility.HtmlAttributeEncode({v})", "System.Text.Encodings.Web.UrlEncoder.Default.Encode({v})"]
WRONG_XSS = ["Regex.Escape({v})", "{v}.Trim()", "System.IO.Path.GetFileName({v})"]
WRONG_REGEX = ["System.Net.WebUtility.HtmlEncode({v})", "{v}.Trim()"]
GOOD = {"xss": ENC, "regex": ["Regex.Escape({v})"]}
WRONG = {"xss": WRONG_XSS, "regex": WRONG_REGEX}
SINK = {"xss": lambda v: [f'return new ContentResult {{ Content = "<p>" + {v} + "</p>", ContentType = "text/html" }};'],
        "regex": lambda v: [rnd.choice([f'var rx = new Regex("^" + {v}); return rx.IsMatch("x") ? "y" : "n";', f'return Regex.IsMatch("x", {v} + "$") ? "y" : "n";'])]}
RET = {"xss": "IActionResult", "regex": "string"}
RULE = {"xss": "XSS_RAW_HTML", "regex": "REGEX_INJECTION"}
# store kinds: decl, write(v), read -> expression
STORES = {
    "field": ("private string _st;", lambda v: f"_st = {v};", "_st"),
    "list": ("private readonly List<string> _st = new();", lambda v: f"_st.Add({v});", "_st[0]"),
    "dto": ("private readonly H{pid} _st = new();", lambda v: f"_st.Value = {v};", "_st.Value"),
    "sb": ("private readonly StringBuilder _st = new();", lambda v: f"_st.Append({v});", "_st.ToString()"),
    "dict": ("private readonly Dictionary<string, string> _st = new();", lambda v: f'_st["k"] = {v};', '_st["k"]'),
    "ctor": ("private string _st;\n    public {cn}() {{ }}", lambda v: f"_st = {v};", "_st"),
}
PRE = '''using System; using System.Collections.Generic; using System.Text; using System.Text.RegularExpressions; using System.Text.Encodings.Web;
using Microsoft.AspNetCore.Mvc; using Microsoft.AspNetCore.Html;
public class Holder { public string Value { get; set; } }
'''
pid = 0
meta = []
for cls in ("xss", "regex"):
    code = [PRE]
    for rep in range(6):
        for store in STORES:
            for pos in ("before", "after", "none"):
                for twin in (False, True, "wrong"):
                    if pos == "none" and twin:
                        continue
                    pid += 1
                    cn = f"P{pid}"
                    decl, write, read = STORES[store]
                    a, b = nm(), nm()
                    put = [f"var {a} = raw;"]
                    show = [f"var {b} = {read};"]
                    mk = lambda v: [f"{v} = " + rnd.choice((GOOD if twin is True else WRONG)[cls]).format(v=v) + ";"]
                    if twin and pos == "before":
                        put += mk(a)
                    put.append(write(a))
                    if twin and pos == "after":
                        show += mk(b)
                    ret = RET[cls]
                    lines = ([f"public class H{pid} {{ public string Value {{ get; set; }} }}"] if store == "dto" else []) + [f"public class {cn} : Controller", "{", "    " + decl.replace("{cn}", cn).replace("{pid}", str(pid)),
                             f'    [HttpPost("/p{pid}")] public void Put(string raw)', "    {"] + ["        " + l for l in put] + ["    }",
                             f'    [HttpGet("/s{pid}")] public {ret} Show()', "    {"] + ["        " + l for l in show + SINK[cls](b)] + ["    }", "}", ""]
                    code += lines
                    meta.append({"id": cn, "cls": cls, "pair": f"{store}>{pos}", "twin": twin is True, "source": store, "layout": pos, "file": f"split_{cls}.cs"})
    open(os.path.join(out, f"split_{cls}.cs"), "w", encoding="utf-8").write("\n".join(code))
json.dump(meta, open(os.path.join(out, "manifest.json"), "w"))
print(len(meta), "probes")
