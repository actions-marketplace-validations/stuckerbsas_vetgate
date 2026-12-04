"""LLM_OUTPUT_TO_SINK: text produced by an LLM call reaches eval / a shell / raw SQL / raw HTML in the same function.

Shared by the C#, Node.js / TypeScript and PHP packs (called from vetgate/agentic.py, focus security). Only in files
that use an LLM SDK (import / using / namespace marker in the raw source). Per function, flow-insensitive, on source
with comments and string contents masked (interpolations stay visible):
  1. a variable assigned from an LLM client call (OpenAI / Anthropic / Gemini / Vercel AI SDK / LangChain /
     Semantic Kernel / Microsoft.Extensions.AI / openai-php) is tainted;
  2. assignments whose right side mentions a tainted name taint their target (two passes), unless the right side
     validates it (schema parse, sanitize / escape / allow-list);
  3. a sink is reported only when a tainted name is in the dangerous argument itself: the code / command / SQL text
     (first argument; every argument after an explicit shell such as "bash", "-c"), or the HTML assigned.

medium  eval / new Function / vm / child_process / Process.Start / shell_exec / system, raw SQL text
low     innerHTML / outerHTML / insertAdjacentHTML / document.write / dangerouslySetInnerHTML / Html.Raw / HtmlString
(kept below high until calibrated on repositories that use LLM SDKs heavily)
"""
from __future__ import annotations

import re

from .core import make_finding, short

SDK_MARKER_RE = re.compile(
    r"""(?x)['"](?:openai|@anthropic-ai/sdk|ai|@ai-sdk/[\w-]+|@google/generative-ai|@google/genai|langchain|
    @langchain/[\w-]+|ollama|groq-sdk|@mistralai/mistralai|cohere-ai)['"/]|
    \busing\s+(?:OpenAI|Anthropic|Azure\.AI\.OpenAI|Microsoft\.SemanticKernel|Microsoft\.Extensions\.AI|
    Google\.GenAI|Mscc\.GenerativeAI|OllamaSharp)\b|
    \buse\s+(?:OpenAI|Anthropic|Gemini|LLPhant|Prism)\\|\bOpenAI::(?:client|factory)\b""")
LLM_CALL_RE = re.compile(
    r"(?i:\b\w*(?:anthropic|claude|llm)\w*)(?:\.beta)?\.messages\.(?:create|stream)\s*\(|"  # not Twilio's client
    r"\.(?:chat\.completions\.create|completions\.create|responses\.create|"
    r"generateContent|generateText|generateObject|streamText|CompleteChatAsync|CompleteChat|"
    r"GetChatMessageContentAsync|GetChatMessageContentsAsync|InvokePromptAsync|CreateChatCompletionAsync|"
    r"GetResponseAsync|GetCompletionsAsync|GetChatCompletionsAsync)\s*\(|"
    r"(?<![\w.])(?:generateText|generateObject|streamText)\s*\(|"
    r"(?i:\b\w*(?:llm|model|chain|chat|agent)\w*)\.(?:invoke|ainvoke)\s*\(|"
    r"->(?:chat|completions|messages|responses)\(\)\s*->\s*create\s*\(")
ASSIGN_RE = re.compile(
    r"(?:^\s*|[;{(]\s*)(?:(?:const|let|var|final|readonly|dynamic|string|object|[A-Z][\w<>,\[\]?]*)\s+)?"
    r"(?P<lhs>\$?[A-Za-z_][\w]*|\{[^}=]*\}|\[[^\]=]*\])\s*(?::\s*[\w<>\[\]|, ]+)?\s*(?<![=!<>])=(?!=|>)\s*(?P<rhs>.+)$")
VALIDATED_RE = re.compile(r"(?i)\b\w*schema\w*\.(?:safe)?parse\w*\s*\(|\bz\.\w+\(|sanitiz|DOMPurify|escape|"
                          r"encode(?:URI|HTML|Html)|allow_?list|whitelist|\bvalidate\w*\s*\(|\bstrip_tags\s*\(|"
                          r"\bhtmlspecialchars\s*\(|HtmlEncoder|HttpUtility\.HtmlEncode")
SHELL_RE = re.compile(r"""^\s*['"](?:/bin/|/usr/bin/)?(?:bash|sh|zsh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)['"]""")
CALL_SINKS = [
    ("medium", "code / command execution",
     re.compile(r"(?<![\w.])eval\s*\(|new\s+Function\s*\(|\bvm\.run\w*\s*\(|\b(?:exec|execSync|spawn|spawnSync|"
                r"execFile|execFileSync)\s*\(|Process\.Start\s*\(|CSharpScript\.\w+\s*\(|"
                r"\b(?:shell_exec|system|passthru|proc_open|popen)\s*\(")),
    ("medium", "raw SQL",
     re.compile(r"\.(?:query|execute|raw|unsafe|\$queryRawUnsafe|\$executeRawUnsafe|FromSqlRaw|ExecuteSqlRaw|"
                r"ExecuteSqlRawAsync|QueryAsync|ExecuteAsync|ExecuteScalarAsync|ExecuteReaderAsync|"
                r"ExecuteNonQueryAsync)\s*\(|->(?:query|exec|prepare)\s*\(|\bmysqli_query\s*\(|"
                r"DB::(?:raw|select|statement|unprepared)\s*\(|new\s+(?:Sql|Npgsql|MySql)Command\s*\(|"
                r"Html\.Raw\s*\(|new\s+HtmlString\s*\(|insertAdjacentHTML\s*\(|document\.write(?:ln)?\s*\(")),
]
# receiver right before `.exec(` that is a regex or a database handle, not child_process
NOT_PROCESS_EXEC_RE = re.compile(r"(?:/[dgimsuvy]*|\bRegExp\([^()]*\)|(?<![\w$])(?:db|sql|stmt|statement|cursor|regex|"
                                 r"regexp|re|pattern|matcher)|\w+(?:Re|Regex|RegExp|Pattern))\.$")
HTML_CALLS = re.compile(r"Html\.Raw|HtmlString|insertAdjacentHTML|document\.write")
ASSIGN_SINK_RE = re.compile(r"\.(?:innerHTML|outerHTML)\s*[+]?=\s*(?P<rhs>.+)$|dangerouslySetInnerHTML\s*=\s*"
                            r"\{\{\s*__html\s*:\s*(?P<jsx>[^}]+)\}\}")
NAME_RE = re.compile(r"\$?[A-Za-z_]\w*")
# `table[parsed.action]`: the model only picks a key; the value comes from a table written in the code (allow-list)
TABLE_LOOKUP_RE = re.compile(r"^\s*(?:await\s+)?(?P<base>\$?[A-Za-z_]\w*)\s*\[[^\]]+\]\s*(?:(?:\?\?|\|\|)[^\[]*)?;?\s*$")


def _names(lhs: str) -> set[str]:
    if lhs[0] in "{[":
        return {n.split(":")[-1].strip() for n in re.split(r"[,\s]+", lhs.strip("{}[] ")) if n.strip()} - {""}
    return {lhs}


def _mentions(text: str, tainted: set[str]) -> str | None:
    for tok in NAME_RE.findall(text):
        if tok in tainted:
            return tok
    return None


def _args(text: str) -> list[str]:
    """Top-level arguments of the call whose `(` starts `text` (single line)."""
    depth, cur, out = 0, [], []
    for ch in text[1:]:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            if depth == 0:
                break
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    out.append("".join(cur))
    return out


def _dangerous_text(line: str, raw: str, m: re.Match, kind: str) -> str:
    """The argument that is code / SQL. `line` is masked, `raw` the same line unmasked (same offsets)."""
    args = _args(line[m.end() - 1:])
    if not args:
        return ""
    if kind.startswith("code") and SHELL_RE.match(raw[m.end():m.end() + len(args[0])]):
        return " ".join(args)  # "bash", "-c " + cmd: the shell runs every argument
    return args[0]


CLIENT_DECL_RE = re.compile(r"(\$?[A-Za-z_]\w*)\s*(?::[^=]+)?=\s*new\s+(?:Anthropic|AnthropicBedrock|AnthropicVertex)\b")


def llm_call_re(file_text: str) -> re.Pattern:
    """LLM_CALL_RE plus `.messages.create(` on variables the file builds with `new Anthropic(...)` (any name: `client`,
    `ai`...): the generic pattern only trusts receivers whose name says anthropic / claude / llm."""
    names = {m.group(1).lstrip("$") for m in CLIENT_DECL_RE.finditer(file_text)}
    if not names:
        return LLM_CALL_RE
    alt = "|".join(re.escape(n) for n in sorted(names))
    return re.compile(LLM_CALL_RE.pattern + rf"|(?<![\w.])(?:this\.)?(?:{alt})(?:\.beta)?\.messages\.(?:create|stream)\s*\(")


def analyze_function(body_text: str, first_line: int, module: str, raw_text: str | None = None,
                     call_re: re.Pattern = LLM_CALL_RE) -> list[dict]:
    """`body_text`: masked function text, `raw_text`: the same text unmasked; returns LLM_OUTPUT_TO_SINK findings."""
    if not call_re.search(body_text):
        return []
    lines = body_text.splitlines()
    raw_lines = (raw_text or body_text).splitlines()
    tainted: set[str] = set()
    for _ in range(2):
        for ln in lines:
            m = ASSIGN_RE.search(ln)
            if not m:
                continue
            rhs = m.group("rhs")
            if VALIDATED_RE.search(rhs):
                continue
            tl = TABLE_LOOKUP_RE.match(rhs)
            if tl and tl.group("base") not in tainted and not call_re.search(rhs):
                continue
            if call_re.search(rhs) or _mentions(rhs, tainted):
                tainted |= _names(m.group("lhs").strip())
    if not tainted:
        return []
    out = []
    for i, ln in enumerate(lines):
        hit = None
        a = ASSIGN_SINK_RE.search(ln)
        if a:
            val = a.group("rhs") or a.group("jsx") or ""
            if not VALIDATED_RE.search(val) and _mentions(val, tainted):
                hit = ("low", "raw HTML", _mentions(val, tainted))
        for sev, kind, rx in CALL_SINKS if hit is None else ():
            m = rx.search(ln)
            if not m:
                continue
            if kind == "code / command execution" and NOT_PROCESS_EXEC_RE.search(ln[:m.start()]):
                continue  # /re/.exec(text), new RegExp(p).exec(text), db.exec(sql): not a process
            danger = _dangerous_text(ln, raw_lines[i] if i < len(raw_lines) else ln, m, kind)
            name = _mentions(danger, tainted) if not VALIDATED_RE.search(danger) else None
            if name:
                html = bool(HTML_CALLS.search(m.group(0)))
                hit = ("low" if html else sev, "raw HTML" if html else kind, name)
                break
        if hit is None:
            continue
        sev, kind, name = hit
        f = make_finding(
            "LLM_OUTPUT_TO_SINK", first_line + i, severity=sev, source=f"{name} (LLM response)",
            guard="model output used without validation: a prompt injection controls it",
            sink=short(f"{kind}: {ln.strip()}", 100),
            reason="Treat model output as untrusted input: parse it into a fixed schema, allow-list actions, "
                   "bind SQL values, escape HTML.")
        f["module"] = module
        out.append(f)
    return out
