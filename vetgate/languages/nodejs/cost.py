"""Denial-of-wallet: paid API calls (Google Maps/Places/Gemini, OpenAI, Anthropic, ...) that can run unbounded.

PAID_API_UNBOUNDED
  medium  call inside a loop / .map/.forEach callback / setInterval / useEffect without a deps array,
          in a file with no visible rate limit, cache or cap
"""
import re

from .common import FUNCTION_LIKE, callee, call_args, enclosing, iter_nodes, line_of, make_finding, node_text

PAID_URL_RE = re.compile(r"(?i)(?:maps|places|routes|vision|translation|language|texttospeech|speech|"
                         r"generativelanguage|aiplatform|customsearch|youtube)\.googleapis\.com|"
                         r"api\.openai\.com|api\.anthropic\.com|api\.mistral\.ai|api\.cohere\.|api\.groq\.com|"
                         r"api\.replicate\.com|api\.stability\.ai|api\.elevenlabs\.io|api\.twilio\.com|"
                         r"api\.sendgrid\.com|api\.mapbox\.com|api\.deepl\.com")
SDK_CHAIN_RE = re.compile(r"(?:chat\.)?completions\.create|messages\.create|responses\.create|embeddings\.create|"
                          r"images\.generate|audio\.\w+\.create|generateContent(?:Stream)?|embedContent|"
                          r"\b(?:geocode|getDetails|nearbySearch|textSearch|findPlaceFromQuery|getPlacePredictions|"
                          r"route|computeRoutes|getDistanceMatrix|placeAutocomplete|placeDetails|reverseGeocode)\b")
SDK_HINT_RE = re.compile(r"(?i)openai|anthropic|@google/(?:genai|generative-ai)|googlemaps|google\.maps|"
                         r"@googlemaps|vertexai|mistral|cohere|groq|replicate")
HTTP_CALLS = {"fetch", "get", "post", "put", "request", "axios", "got", "ky"}
LOOPS = {"for_statement", "for_in_statement", "while_statement", "do_statement"}
ITER_METHODS = {"map", "forEach", "flatMap", "filter", "reduce", "some", "every"}
LIMIT_RE = re.compile(r"(?i)rate.?limit|throttle|debounce|p-limit|pLimit|bottleneck|quota|\bcache\b|lru|memoiz|"
                      r"maxCalls|maxRequests|useMemo|useQuery|swr")


def _is_paid(call, src: bytes, sdk_file: bool) -> str | None:
    recv, name = callee(call, src)
    fn = call.child_by_field_name("function")
    chain = node_text(fn, src) if fn is not None else ""
    if name in HTTP_CALLS or recv in HTTP_CALLS:
        args = call_args(call)
        if args:
            m = PAID_URL_RE.search(node_text(args[0], src))
            if m:
                return m.group(0)
    if sdk_file and SDK_CHAIN_RE.search(chain):
        return chain[:60]
    return None


def _unbounded_context(call, src: bytes) -> str | None:
    n = call.parent
    while n is not None:
        if n.type in LOOPS:
            return "inside a loop"
        if n.type in FUNCTION_LIKE:
            outer = n.parent.parent if n.parent is not None and n.parent.type == "arguments" else None
            if outer is not None and outer.type == "call_expression":
                recv, name = callee(outer, src)
                if name in ITER_METHODS:
                    return f"inside .{name}() over a collection"
                if name == "setInterval":
                    return "inside setInterval"
                if name in {"useEffect", "useLayoutEffect"} and len(call_args(outer)) < 2:
                    return "inside useEffect with no dependency array (runs on every render)"
            return None
        n = n.parent
    return None


def analyze(root, src: bytes, **_) -> list[dict]:
    code = src.decode("utf-8", errors="ignore")
    sdk_file = bool(SDK_HINT_RE.search(code))
    limited = bool(LIMIT_RE.search(code))
    out = []
    for n in iter_nodes(root):
        if n.type != "call_expression":
            continue
        api = _is_paid(n, src, sdk_file)
        if not api:
            continue
        ctx = _unbounded_context(n, src)
        if ctx is None or limited and not ctx.startswith("inside useEffect"):
            continue
        f = make_finding("PAID_API_UNBOUNDED", line_of(n), severity="medium", confidence=0.7,
                         source=f"paid API call {api}", guard=f"{ctx}, no rate limit / cache / cap",
                         sink="per-request billing",
                         reason="Each iteration is billed; a large list, a render loop or a timer can run up a big "
                                "invoice. Batch, cache, cap the count (p-limit / max items) or move it behind a quota.")
        f["module"] = "nodejs-security"
        out.append(f)
    return out
