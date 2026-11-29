"""C# ports of the Node rules: SELF_RECURSION (quality, low) and PAID_API_UNBOUNDED (security, medium)."""
import re

from .common import enclosing, invocation_name, iter_nodes, line_of, make_finding, node_text

METHODS = {"method_declaration", "local_function_statement"}
FUNCS = METHODS | {"lambda_expression", "anonymous_method_expression", "constructor_declaration",
                   "accessor_declaration"}
LOOPS = {"for_statement", "foreach_statement", "while_statement", "do_statement"}
ITER_METHODS = {"Select", "SelectMany", "ForEach", "Where", "Aggregate", "ForEachAsync", "Any", "All"}
PAID_URL_RE = re.compile(r"(?i)(?:maps|places|routes|vision|translation|language|texttospeech|speech|"
                         r"generativelanguage|aiplatform|customsearch|youtube)\.googleapis\.com|"
                         r"api\.openai\.com|api\.anthropic\.com|api\.mistral\.ai|api\.cohere\.|api\.groq\.com|"
                         r"openai\.azure\.com|api\.twilio\.com|api\.sendgrid\.com|api\.mapbox\.com|api\.deepl\.com")
SDK_HINT_RE = re.compile(r"\busing\s+(?:OpenAI|Anthropic|Azure\.AI\.OpenAI|Google\.Cloud\.\w+|Google\.Maps|"
                         r"GoogleApi|Mscc\.GenerativeAI|Google\.GenAI|Twilio|SendGrid)\b")
SDK_METHODS = re.compile(r"^(?:CompleteChat|CompleteChatAsync|GetChatCompletions?(?:Async)?|CreateAsync|"
                         r"GenerateContent(?:Async)?|GenerateEmbeddings?(?:Async)?|GetEmbeddings?(?:Async)?|"
                         r"GenerateImage(?:Async)?|Geocode(?:Async)?|ReverseGeocode(?:Async)?|"
                         r"Autocomplete(?:Async)?|PlaceDetails(?:Async)?|ComputeRoutes(?:Async)?|"
                         r"DetectText(?:Async)?|TranslateText(?:Async)?|SendEmailAsync|Messages\w*Async)$")
HTTP_METHODS = {"GetAsync", "PostAsync", "PutAsync", "SendAsync", "GetStringAsync", "GetFromJsonAsync",
                "PostAsJsonAsync", "GetByteArrayAsync", "GetStreamAsync"}
LIMIT_RE = re.compile(r"(?i)RateLimit|Throttl|SemaphoreSlim|IMemoryCache|IDistributedCache|HybridCache|"
                      r"OutputCache|\bTake\(|MaxCalls|MaxRequests|Quota|Polly")


def _paid(inv, src: bytes, sdk_file: bool) -> str | None:
    recv, name = invocation_name(inv, src)
    if name in HTTP_METHODS:
        args = inv.child_by_field_name("arguments")
        m = PAID_URL_RE.search(node_text(args, src)) if args is not None else None
        if m:
            return m.group(0)
    if sdk_file and SDK_METHODS.match(name):
        return f"{recv}.{name}"[:60]
    return None


def _unbounded(inv, src: bytes) -> str | None:
    n = inv.parent
    while n is not None:
        if n.type in LOOPS:
            return "inside a loop"
        if n.type in FUNCS:
            if n.type == "lambda_expression":
                outer = enclosing(n, {"invocation_expression"})
                if outer is not None:
                    _, name = invocation_name(outer, src)
                    if name in ITER_METHODS:
                        return f"inside .{name}() over a collection"
            return None
        n = n.parent
    return None


def _arity(fn) -> int:
    params = fn.child_by_field_name("parameters")
    return len([c for c in params.children if c.type == "parameter"]) if params is not None else 0


def analyze_recursion(root, src: bytes) -> list[dict]:
    out = []
    overloads: dict[tuple[str, int], int] = {}
    for fn in iter_nodes(root):
        if fn.type in METHODS and fn.child_by_field_name("name") is not None:
            key = (node_text(fn.child_by_field_name("name"), src), _arity(fn))
            overloads[key] = overloads.get(key, 0) + 1
    for fn in iter_nodes(root):
        if fn.type not in METHODS:
            continue
        name_node = fn.child_by_field_name("name")
        body = fn.child_by_field_name("body")
        if name_node is None or body is None:
            continue
        name = node_text(name_node, src)
        arity = _arity(fn)
        if overloads.get((name, arity), 0) > 1:
            continue  # Equals(object) -> Equals(T): a same-arity overload, not recursion
        for inv in iter_nodes(body):
            if inv.type != "invocation_expression":
                continue
            recv, cname = invocation_name(inv, src)
            args = inv.child_by_field_name("arguments")
            arg_nodes = [c for c in args.children if c.type == "argument"] if args is not None else []
            nargs = len(arg_nodes)
            # `Equals(obj as T)` / `Load((Plugin)x)`: the cast picks another (possibly inherited) overload
            casts = any(any(g.type in {"as_expression", "cast_expression"} for g in a.named_children)
                        for a in arg_nodes)
            if cname == name and recv in {"", "this"} and nargs == arity and not casts and \
                    enclosing(inv, METHODS).id == fn.id:
                f = make_finding("SELF_RECURSION", line_of(inv), severity="low",
                                 source=f"{name}() calls itself", guard="recursion depth depends on the input",
                                 sink="call stack",
                                 reason="Deep or malformed input overflows the stack (StackOverflowException cannot "
                                        "be caught in .NET); use a loop with an explicit stack or a depth limit.")
                f["module"] = "csharp-quality"
                out.append(f)
                break
    return out


def analyze_cost(root, src: bytes, code: str) -> list[dict]:
    sdk_file = bool(SDK_HINT_RE.search(code))
    if LIMIT_RE.search(code):
        return []
    out = []
    for inv in iter_nodes(root):
        if inv.type != "invocation_expression":
            continue
        api = _paid(inv, src, sdk_file)
        ctx = _unbounded(inv, src) if api else None
        if ctx:
            f = make_finding("PAID_API_UNBOUNDED", line_of(inv), severity="medium", confidence=0.7,
                             source=f"paid API call {api}", guard=f"{ctx}, no rate limit / cache / cap",
                             sink="per-request billing",
                             reason="Each iteration is billed; a large list can run up a big invoice. Batch, cache "
                                    "(IMemoryCache), cap the count (.Take / SemaphoreSlim) or add a rate limiter.")
            f["module"] = "csharp-security"
            out.append(f)
    return out
