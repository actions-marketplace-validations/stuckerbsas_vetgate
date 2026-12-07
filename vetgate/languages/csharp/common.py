"""Shared tree-sitter helpers, finding schema and intra-procedural taint engine for C# modules.

Scope is strictly single-file / intra-procedural: taint starts at locally identifiable
request inputs (endpoint parameters, Request.* accessors) and propagates through local
assignments inside one method / lambda. No cross-file or inter-procedural tracking.
"""
import re
from pathlib import Path

import tree_sitter_c_sharp as tscsharp
from tree_sitter import Language, Parser

from ...core import SEVERITY_RANK, make_finding, short  # noqa: F401  (shared finding schema)

CS_LANGUAGE = Language(tscsharp.language())
cs_parser = Parser(CS_LANGUAGE)


FUNCTION_LIKE = {
    "method_declaration", "constructor_declaration", "local_function_statement",
    "lambda_expression", "anonymous_method_expression", "accessor_declaration",
    "operator_declaration", "conversion_operator_declaration",
}
CLASS_LIKE = {"class_declaration", "record_declaration", "struct_declaration", "interface_declaration",
              "record_struct_declaration"}
STRING_NODES = {"string_literal", "verbatim_string_literal", "raw_string_literal", "character_literal"}
LITERAL_NODES = STRING_NODES | {
    "integer_literal", "real_literal", "boolean_literal", "null_literal",
}

HTTP_ATTR_NAMES = {
    "HttpGet", "HttpPost", "HttpPut", "HttpDelete", "HttpPatch", "HttpHead", "HttpOptions",
    "HttpGetAttribute", "HttpPostAttribute", "HttpPutAttribute", "HttpDeleteAttribute",
    "HttpPatchAttribute", "HttpHeadAttribute", "HttpOptionsAttribute",
    "Function", "FunctionAttribute",
}
# Remote-operation attributes (WCF, ASMX / SOAP, JSON-RPC): the method is callable by remote clients.
OPERATION_ATTRS = {"OperationContract", "OperationContractAttribute", "WebMethod", "WebMethodAttribute", "WebGet", "WebInvoke",
                   "JsonRpcMethod", "SoapDocumentMethod", "SoapRpcMethod"}
FROM_ATTR_NAMES = {
    "FromQuery", "FromRoute", "FromBody", "FromForm", "FromHeader",
    "FromQueryAttribute", "FromRouteAttribute", "FromBodyAttribute", "FromFormAttribute", "FromHeaderAttribute",
}
MODEL_BINDERS = {"Bind", "BindAndValidate", "BindTo", "BindModel"}
MAP_METHODS = {"MapGet", "MapPost", "MapPut", "MapDelete", "MapPatch", "MapMethods", "Map"}
# Parameter types that can carry attacker-controlled text.
TEXT_TYPE_RE = re.compile(r"^(?:string\??|string\[\]\??|IFormFile\??|StringValues\??|IEnumerable<string>\??|List<string>\??)$")
# ASP.NET Core (Query, Form, Headers, RouteValues, Cookies, Body, Path) and classic System.Web (QueryString, Params,
# ServerVariables, RawUrl, PathInfo, Files, InputStream, Unvalidated, and the `Request["x"]` indexer).
CLAIM_READERS = {"FindFirst", "FindFirstValue", "FindAll", "GetClaim"}
# identity claims every identity provider issues itself (a Guid / number): not text a user picked
ID_CLAIM_RE = re.compile(r"(?i)NameIdentifier|[\"'](?:sub|oid|tid|jti|uid|nameid|user_?id|id)[\"']")
REQUEST_SOURCE_RE = re.compile(
    r"\b(?:Request|HttpContext\.Request|req)\s*\.\s*(?:Query|Form|Headers|RouteValues|Cookies|Body|Path|QueryString|"
    r"Params|ServerVariables|RawUrl|PathInfo|Files|InputStream|Unvalidated|ContentType|UserAgent)\b"
    r"|\bRequest\s*\[\s*\""
    r"|\bRouteData\s*\.\s*(?:Values|DataTokens)\b"  # System.Web.Routing / MVC route values
    r"|\bHeaders\s*\??\.\s*(?:ContentDisposition|Authorization)\b"  # headers of a received HttpContent / HttpRequestMessage
)
# WebForms controls whose .Text / .Value comes from the posted form
WEBFORMS_INPUT_TYPES = {"TextBox", "HtmlInputText", "HtmlTextArea", "HtmlInputHidden", "HiddenField", "HtmlInputPassword"}
# ServerVariables keys that the web server fixes itself or that are IP/number/enum shaped.
# Client-derived ones (SERVER_NAME, REMOTE_HOST, AUTH_USER, LOGON_USER, HTTP_*, ...) are NOT here.
_SV_KEYS = (r"REMOTE_ADDR|LOCAL_ADDR|SERVER_PORT|SERVER_PORT_SECURE|HTTPS|REQUEST_METHOD|INSTANCE_ID|"
            r"GATEWAY_INTERFACE|SERVER_PROTOCOL")
SERVER_VAR_SAFE_RE = re.compile(
    r"\A\s*(?:[\w.]*\.)?ServerVariables\s*(?:\[\s*\"(?:" + _SV_KEYS + r")\"\s*\]|"
    r"\.Get\(\s*\"(?:" + _SV_KEYS + r")\"\s*\))\s*\Z"
)
# Member accesses that turn a tainted string into a non-injectable value.
NON_PROPAGATING_MEMBERS = {"Length", "Count", "IsEmpty", "HasValue", "Any", "GetHashCode"}
NUMERIC_SANITIZERS = {
    "Parse", "TryParse", "ToInt32", "ToInt64", "ToBoolean", "ToDecimal", "ToDouble",
    "IsNullOrEmpty", "IsNullOrWhiteSpace", "Equals", "Contains", "StartsWith", "EndsWith",
    "IsMatch", "Exists", "Compare",
}
COMPARISON_OPS = {"==", "!=", "<", ">", "<=", ">=", "&&", "||"}
STRING_PASSTHROUGH = {"ToString", "Trim", "TrimStart", "TrimEnd", "ToLower", "ToLowerInvariant", "ToUpper",
                      "ToUpperInvariant", "Replace", "Substring", "First", "FirstOrDefault", "Single", "SingleOrDefault"}
REQUEST_TYPES = {"HttpRequest", "HttpRequestBase", "HttpListenerRequest"}
# Parameter types that carry a received message / event payload (queue consumers, event hubs, MassTransit)
MESSAGE_TYPES = {"ServiceBusReceivedMessage", "ProcessMessageEventArgs", "QueueMessage", "CloudQueueMessage",
                 "BasicDeliverEventArgs", "EventData", "ProcessEventArgs", "ConsumeContext", "BrokeredMessage",
                 # AWS Lambda event payloads, Kafka, Pub/Sub, Event Grid, isolated-worker HTTP triggers
                 "APIGatewayProxyRequest", "APIGatewayHttpApiV2ProxyRequest", "ALBTargetGroupRequest", "SQSEvent",
                 "SQSMessage", "SNSEvent", "SNSMessage", "KinesisEvent", "ConsumeResult", "PubsubMessage", "ReceivedMessage",
                 "EventGridEvent", "CloudEvent", "HttpRequestData", "ProcessSessionMessageEventArgs", "MessageReceivedEventArgs"}
# Events whose handler receives a message payload as its last parameter, with the declared types that own them
MESSAGE_EVENTS = {"Received", "ProcessMessageAsync", "ProcessEventAsync", "MessageReceived", "OnMessage", "OnMessageAsync",
                  "ReceivedAsync"}
MESSAGE_CLIENTS = {"EventingBasicConsumer", "AsyncEventingBasicConsumer", "ServiceBusProcessor", "ServiceBusSessionProcessor",
                   "EventProcessorClient", "QueueClient", "SubscriptionClient", "EventHubConsumerClient", "IModel",
                   "MqttClient", "IMqttClient", "ManagedMqttClient"}
# Clients whose pull calls hand out received messages (the push style is MESSAGE_EVENTS / MESSAGE_CLIENTS)
MESSAGE_PULLS = {"Consume", "Receive", "ReceiveAsync", "ReceiveMessage", "ReceiveMessageAsync", "ReceiveMessages",
                 "ReceiveMessagesAsync", "BasicGet", "GetMessage", "GetMessageAsync", "GetMessages", "GetMessagesAsync", "Poll"}
MESSAGE_PULL_CLIENTS = {"IConsumer", "Consumer", "ServiceBusReceiver", "ServiceBusSessionReceiver", "IModel", "QueueClient",
                        "QueueMessage", "IAmazonSQS", "AmazonSQSClient", "EventHubConsumerClient", "IMqttClient", "MqttClient"}
BODY_TYPES = {"JsonElement", "JsonDocument", "JsonNode", "JsonObject", "JObject", "JToken", "JArray", "XmlDocument",
              "XDocument", "XElement", "IFormCollection", "IQueryCollection", "IHeaderDictionary", "NameValueCollection"}
FRAMEWORK_PARAM_TYPES = {"CancellationToken", "HttpContext", "HttpResponse", "ClaimsPrincipal", "ILogger", "IConfiguration",
                         "ServerCallContext", "IServerStreamWriter", "ModelStateDictionary", "IFormFile", "LinkGenerator",
                         "IWebHostEnvironment", "IHostEnvironment", "IServiceProvider", "IHttpClientFactory", "Task"}
DTO_SUFFIX_RE = re.compile(r"(?:Model|Request|Dto|DTO|Input|Command|Query|Form|ViewModel|Payload|Body|Params|Args|"
                           r"Criteria|Filter|Filters|Update|Patch|Create)$")
COLLECTION_TYPE_RE = re.compile(r"^(?:I?Dictionary|List|IList|IEnumerable|ICollection|IReadOnlyList|IReadOnlyCollection|"
                                r"IReadOnlyDictionary|HashSet|ISet|Collection)<(.+)>\??$")
SCHEME_ONLY_RE = re.compile(r"^(?:[A-Za-z][A-Za-z0-9+.-]*:)?//$")
READER_GETTERS = {"GetString", "GetValue", "GetFieldValue", "GetSqlString", "GetSqlValue", "GetFieldValueAsync"}
DB_READER_RE = re.compile(r"DataReader\b|\bExecuteReader\w*\(|\bExecuteReaderAsync\(")
BUILDER_APPENDS = {"Append", "AppendLine", "AppendFormat", "AppendJoin", "Insert"}
CALLBACK_METHODS = {"Select", "SelectMany", "Where", "All", "Any", "First", "FirstOrDefault", "Last", "LastOrDefault", "Single",
                    "SingleOrDefault", "ForEach", "Aggregate", "OrderBy", "OrderByDescending", "ThenBy", "GroupBy",
                    "ToDictionary", "ToLookup", "Count", "TakeWhile", "SkipWhile", "ContinueWith", "Then", "Zip", "Min", "Max",
                    "Sum", "Exists", "Find", "FindAll", "ConvertAll", "RemoveAll", "TrueForAll", "ForAll", "Let", "Tap", "Map",
                    "SelectAwait", "WhereAwait", "Distinct", "DistinctBy", "ThenByDescending", "Join", "Contains"}
PROJECTION_METHODS = {"Select", "SelectMany", "Aggregate", "ToDictionary", "ToLookup", "Zip", "ConvertAll", "SelectAwait",
                      "ContinueWith"}
HOST_PARTS = {"Host", "Authority", "DnsSafeHost", "IdnHost"}
# Which kinds of check protect which sink class. A path-prefix check says nothing about SQL text; IsLocalUrl only
# protects redirects; a host allow-list protects SSRF and redirects; "general" (a literal allow-list, an enum, a
# restrictive anchored pattern) protects every sink. Unknown sink class: only "general" counts.
CLEARS = {"path": {"path", "general"}, "redirect": {"url", "host", "general"}, "ssrf": {"host", "general"},
          "xss": {"general"}}
GENERAL_ONLY = {"general"}
# Calls that only change the shape of their first argument (JSON / XML / base64 decoding): taint passes through.
REDUCERS_NON_TEXT = {"Sum", "Count", "LongCount", "Any", "All", "Average"}
DATA_DECODERS = {"Deserialize", "DeserializeObject", "DeserializeAsync", "DeserializeFromString", "DeserializeAnonymousType",
                 "FromJson", "FromBase64String", "ParseAdd", "ParseQueryString", "ParseQuery"}
DOCUMENT_TYPES = {"BsonDocument", "BsonArray", "JsonDocument", "JObject", "JArray", "JToken", "JsonNode", "JsonObject", "XDocument", "XElement", "XmlDocument"}
DECODERS = {"UnescapeDataString", "UrlDecode", "UrlDecodeToBytes", "HtmlDecode", "UnescapeUriString", "Decode"}
# Methods that hand a value out through an `out` argument when called on tainted data.
OUT_CARRIERS = {"TryGetValue", "TryGetProperty", "TryGetValues", "TryGetFirst", "TryGetNonEnumeratedCount"}
STORE_SETS = {"SetString", "SetInt32", "SetObject", "Set", "SetItem"}  # Session / cache / TempData style key-value stores
COLLECTION_ADDS = {"Add", "AddRange", "Push", "Enqueue", "TryAdd", "AddFirst", "AddLast", "Prepend"}
STRING_BUILDERS = {"Format", "Concat", "Join", "Combine", "GetFullPath", "Append", "AppendLine", "AppendFormat",
                   "Insert", "Replace", "UrlDecode", "UnescapeDataString", "GetString", "FromBase64String", "Trim",
                   "ToString", "ChangeExtension", "Create", "FromResult", "GetBytes"}
_NH = object()  # "not a leading-specific shape": the ordinary carrier logic decides
UNVERIFIED = "(unverified helper, body not visible:"
MEMBERS_MARK = "(members: "
QUEUE_PULL_RE = re.compile(r"^(?:Try)?(?:Dequeue|Receive|Consume|Pull|Poll|Pop|ReadMessage|GetMessage|NextMessage|NextJob|FetchNext)\w*$")
WORKER_BASES = {"BackgroundService", "IHostedService", "IHostedLifecycleService", "IHostedServiceBase"}
LDAP_META = "*()"
NEUTRALISING_CALLS = {"Replace", "Contains", "IndexOfAny", "Select", "Concat", "Append", "Where", "Escape", "Join", "Aggregate"}
SANITIZER_NAME_RE = re.compile(r"(?i)^(?:sanitiz|validat|ensure|clean|safe|escape|encode|whitelist|allowlist)")
_HTML = {"xss"}
_URL = {"xss", "redirect", "ssrf", "path"}
CLASS_SANITIZERS = {"HtmlEncode": _HTML, "HtmlAttributeEncode": _HTML, "JavaScriptStringEncode": _HTML, "Encode": _HTML,
                    "Sanitize": _HTML, "UrlEncode": _URL, "EscapeDataString": _URL | {"general"}, "EscapeUriString": _URL,
                    "GetFileName": {"path", "redirect", "ssrf"}, "GetFileNameWithoutExtension": {"path", "redirect", "ssrf"},
                    "Escape": {"regex"}}
FRAMEWORK_ENCODER_TYPES = {"HttpUtility", "WebUtility", "HtmlEncoder", "UrlEncoder", "JavaScriptEncoder", "Uri", "Path",
                           "AntiXssEncoder", "Sanitizer", "HtmlSanitizer", "Server", "HttpServerUtility", "System", "Web",
                           "Html", "Url", "Microsoft", "AntiXss", "Default", "Regex"}
ENCODERS = {"HtmlEncode", "HtmlAttributeEncode", "JavaScriptStringEncode", "UrlEncode", "EscapeDataString",
            "EscapeUriString", "Encode", "Sanitize"}
SAFE_TYPE_NAMES = {"int", "long", "short", "byte", "uint", "ulong", "double", "float", "decimal", "bool", "Guid",
                   "Int32", "Int64", "Boolean", "Decimal", "Double", "DateTime", "DateTimeOffset", "TimeSpan"}
SAFE_TYPE_RE = re.compile(r"^(?:" + "|".join(sorted(SAFE_TYPE_NAMES)) + r")\??$")


# Cross-file (vetgate/crossfile.py + csharp/xfile.py): the resolver of the file being analyzed. Every TaintAnalyzer built
# while it is set (the rule modules build several) reads it; None keeps the engine strictly single-file.
XF_STATE: dict = {"active": None}
NOT_RESOLVED = object()


def type_core(txt: str) -> str:
    """`Ns.List<Foo>?` -> `List`, `Foo[]` -> `Foo`: the last simple type name, generics / nullability dropped."""
    t = re.sub(r"\s+", "", txt).replace("?", "")
    if t.startswith("global::"):
        t = t[8:]
    return t.split("<")[0].split("[")[0].split(".")[-1]


def node_text_cached(node) -> str:
    return node.text.decode("utf-8", errors="ignore")


def node_text(node, source_bytes: bytes) -> str:
    return source_bytes[node.start_byte:node.end_byte].decode("utf-8", errors="ignore")


def line_of(node) -> int:
    return node.start_point[0] + 1


def iter_nodes(root, skip_types: frozenset | set = frozenset()):
    """Pre-order DFS in source order. Does not descend into nodes whose type is in skip_types (root excluded)."""
    stack = [root]
    while stack:
        n = stack.pop()
        yield n
        if n is not root and n.type in skip_types:
            continue
        stack.extend(reversed(n.children))


def has_descendant_type(node, target_type: str) -> bool:
    return any(n.type == target_type for n in iter_nodes(node) if n is not node)


def is_test_file(path: Path) -> bool:
    lower_parts = {p.lower() for p in path.parts}
    if lower_parts & {"tests", "test", "spec", "specs"}:
        return True
    if any(p.endswith((".tests", ".test", ".smoketests", ".integrationtests")) for p in lower_parts):
        return True
    name = path.name.lower()
    return name.endswith(("tests.cs", "test.cs", "spec.cs"))


def extract_attribute_names(node, source_bytes: bytes) -> set[str]:
    names = set()
    for child in node.children:
        if child.type == "attribute_list":
            for attr in child.children:
                if attr.type == "attribute":
                    name_node = attr.child_by_field_name("name") or (attr.children[0] if attr.children else None)
                    if name_node:
                        txt = node_text(name_node, source_bytes).split(".")[-1].split("(")[0].strip()
                        if txt:
                            names.add(txt)
    return names


def invocation_name(inv, source_bytes: bytes) -> tuple[str, str]:
    """Return (receiver_text, method_name) for an invocation_expression."""
    fn = inv.child_by_field_name("function")
    if fn is None:
        return "", ""
    if fn.type == "member_access_expression":
        recv = fn.child_by_field_name("expression")
        name = fn.child_by_field_name("name")
        name_txt = node_text(name, source_bytes) if name else ""
        name_txt = name_txt.split("<")[0]
        return (node_text(recv, source_bytes) if recv else ""), name_txt
    if fn.type == "generic_name":
        return "", node_text(fn, source_bytes).split("<")[0]
    if fn.type == "conditional_access_expression":  # recv?.Method(...)
        mb = next((c for c in fn.children if c.type == "member_binding_expression"), None)
        nm = mb.child_by_field_name("name") if mb is not None else None
        if nm is not None:
            cond = fn.child_by_field_name("condition")
            return (node_text(cond, source_bytes) if cond is not None else ""), node_text(nm, source_bytes).split("<")[0]
    return "", node_text(fn, source_bytes)


def call_arguments(call) -> list:
    args = call.child_by_field_name("arguments") or next((c for c in call.children if c.type == "argument_list"), None)
    if args is None:
        return []
    out = []
    for a in args.children:
        if a.type == "argument":
            named = any(c.type == "name_colon" for c in a.children)
            expr = [c for c in a.children if c.is_named and c.type != "name_colon"]
            if expr and not named:
                out.append(expr[-1])
            elif expr and named:
                out.append(expr[-1])
    return out


def enclosing(node, types: set[str]):
    curr = node.parent
    while curr is not None:
        if curr.type in types:
            return curr
        curr = curr.parent
    return None


def enclosing_member_name(node, source_bytes: bytes) -> str:
    m = enclosing(node, {"method_declaration", "constructor_declaration", "local_function_statement", "property_declaration"})
    if m is None:
        return ""
    name = m.child_by_field_name("name")
    return node_text(name, source_bytes) if name else ""


def declared_type_names(node, name: str, source_bytes: bytes) -> list[str]:
    """Declared type text(s) of the variable / field / parameter `name` visible from `node` in this file (same
    function first, then the class fields). `var x = new T(...)` gives T; `var x = y.CreateNavigator()` gives the
    initializer text. Empty when the name is not declared in the file."""
    out: list[str] = []
    scopes = []
    s = enclosing(node, FUNCTION_LIKE)
    while s is not None:
        scopes.append(s)
        s = enclosing(s, FUNCTION_LIKE)
    cls = enclosing(node, {"class_declaration", "struct_declaration", "record_declaration"})
    if cls is not None:
        scopes.append(cls)
    for sc in scopes:
        for d in iter_nodes(sc):
            if d.type == "parameter":
                dn, dt = d.child_by_field_name("name"), d.child_by_field_name("type")
                if dn is not None and dt is not None and node_text(dn, source_bytes) == name:
                    out.append(node_text(dt, source_bytes))
            elif d.type == "variable_declarator":
                dn = d.child_by_field_name("name") or next((c for c in d.children if c.type == "identifier"), None)
                if dn is None or node_text(dn, source_bytes) != name:
                    continue
                decl = d.parent
                dt = decl.child_by_field_name("type") if decl is not None and decl.type == "variable_declaration" else None
                ttxt = node_text(dt, source_bytes) if dt is not None else ""
                if ttxt in {"", "var"}:
                    init = [c for c in d.children if c.is_named and c is not dn]
                    ttxt = node_text(init[-1], source_bytes) if init else ""
                out.append(ttxt)
        if out:
            break
    return out


def tuple_elements(value, i: int, n: int) -> list:
    """Expressions that may supply element `i` of an `n`-element deconstruction: the i-th item of a tuple
    literal, through parentheses and the branches of a conditional / switch expression. A value that is not a
    tuple literal (a call, a variable) is opaque: the whole value stands for every element."""
    t = value.type
    if t == "tuple_expression":
        items = [next((c for c in a.children if c.is_named), None) for a in value.children if a.type == "argument"]
        return [items[i]] if len(items) == n and items[i] is not None else [value]
    if t == "parenthesized_expression":
        inner = [c for c in value.children if c.is_named]
        return tuple_elements(inner[0], i, n) if inner else [value]
    if t == "conditional_expression":
        out = []
        for b in (value.child_by_field_name("consequence"), value.child_by_field_name("alternative")):
            if b is not None:
                out.extend(tuple_elements(b, i, n))
        return out
    if t == "switch_expression":
        out = []
        for arm in value.children:
            if arm.type == "switch_expression_arm":
                vals = [c for c in arm.children if c.is_named]
                if vals:
                    out.extend(tuple_elements(vals[-1], i, n))
        return out or [value]
    return [value]


def collect_const_names(root, source_bytes: bytes) -> set[str]:
    """Names that only ever hold constant text in this file.

    `const` fields/locals, `static readonly` fields with a literal initializer, and locals initialized from
    literals/constants that are never reassigned (e.g. `var cte = @"WITH ..."; Raw(cte + @"SELECT ...")`).
    """
    names: set[str] = set()
    reassigned: set[str] = set()
    literal_locals: list[tuple[str, object]] = []
    for n in iter_nodes(root):
        if n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            if left is not None and left.type == "identifier":
                reassigned.add(node_text(left, source_bytes))
            continue
        if n.type not in {"field_declaration", "local_declaration_statement"}:
            continue
        mods = {node_text(c, source_bytes) for c in n.children if c.type == "modifier"}
        is_const = "const" in mods or bool(n.children) and node_text(n.children[0], source_bytes) == "const"
        is_static_ro = {"static", "readonly"} <= mods
        for d in iter_nodes(n):
            if d.type != "variable_declarator":
                continue
            name = d.child_by_field_name("name")
            value = [c for c in d.children if c.is_named and c is not name]
            if name is None:
                continue
            if is_const or (is_static_ro and value and is_constant_expr(value[-1], set(), source_bytes)):
                names.add(node_text(name, source_bytes))
            elif n.type == "local_declaration_statement" and value:
                literal_locals.append((node_text(name, source_bytes), value[-1]))
    # Locals may build on each other (a = "x"; b = a + "y"), so resolve in declaration order.
    # A name reused for a dynamic local anywhere in the file is never treated as constant (name-based, no scopes).
    dynamic_decl: set[str] = set()
    for name, value in literal_locals:
        if name not in reassigned and name not in dynamic_decl and is_constant_expr(value, names, source_bytes):
            names.add(name)
        else:
            dynamic_decl.add(name)
            names.discard(name)
    return names


def is_constant_expr(expr, const_names: set[str], source_bytes: bytes) -> bool:
    """True if expr is built only from literals, interpolation-free strings, nameof() and known constants."""
    t = expr.type
    if t in LITERAL_NODES:
        return True
    if t == "interpolated_string_expression":
        return not any(c.type == "interpolation" for c in expr.children) or all(
            is_constant_expr(_interp_expr(c), const_names, source_bytes) for c in expr.children if c.type == "interpolation"
        )
    if t == "parenthesized_expression":
        inner = [c for c in expr.children if c.is_named]
        return bool(inner) and is_constant_expr(inner[0], const_names, source_bytes)
    if t == "binary_expression":
        left, right = expr.child_by_field_name("left"), expr.child_by_field_name("right")
        return bool(left and right) and is_constant_expr(left, const_names, source_bytes) and is_constant_expr(right, const_names, source_bytes)
    if t == "identifier":
        return node_text(expr, source_bytes) in const_names
    if t == "member_access_expression":
        name = expr.child_by_field_name("name")
        return bool(name) and node_text(name, source_bytes) in const_names
    if t == "invocation_expression":
        _, name = invocation_name(expr, source_bytes)
        return name == "nameof"
    return False


def _interp_expr(interp):
    inner = [c for c in interp.children if c.is_named and c.type not in {"interpolation_brace", "interpolation_alignment_clause", "interpolation_format_clause"}]
    return inner[0] if inner else interp


def dynamic_parts(expr, const_names: set[str], source_bytes: bytes) -> list[str]:
    """Non-constant fragments of a string-building expression (interpolations and + operands)."""
    parts = []
    t = expr.type
    if t == "interpolated_string_expression":
        for c in expr.children:
            if c.type == "interpolation":
                e = _interp_expr(c)
                if not is_constant_expr(e, const_names, source_bytes):
                    parts.append(node_text(e, source_bytes))
    elif t == "binary_expression" and node_text(expr.child_by_field_name("operator"), source_bytes) == "+":
        for side in (expr.child_by_field_name("left"), expr.child_by_field_name("right")):
            if side is not None:
                parts.extend(dynamic_parts(side, const_names, source_bytes))
    elif t == "parenthesized_expression":
        inner = [c for c in expr.children if c.is_named]
        if inner:
            parts.extend(dynamic_parts(inner[0], const_names, source_bytes))
    elif t == "invocation_expression" and _text_template_args(expr, source_bytes) is not None:
        for a in _text_template_args(expr, source_bytes):  # string.Format("..{0}..", x) / string.Concat(a, b) / string.Join(sep, a, b)
            parts.extend(dynamic_parts(a, const_names, source_bytes))
    elif not is_constant_expr(expr, const_names, source_bytes):
        parts.append(node_text(expr, source_bytes))
    return parts


def _text_template_args(expr, src: bytes):
    """The pieces `string.Format` / `string.Concat` / `string.Join` splice into a text, else None."""
    recv, name = invocation_name(expr, src)
    if name not in {"Format", "Concat", "Join"} or recv.replace(" ", "") not in {"string", "String", "System.String"}:
        return None
    args = call_arguments(expr)
    if name in {"Format", "Join"}:
        args = args[1:]
    if len(args) == 1 and args[0].type in {"array_creation_expression", "implicit_array_creation_expression"}:
        return [c for c in args[0].children if c.is_named]
    return args


def is_string_building(expr, const_names: set[str], source_bytes: bytes) -> bool:
    """Interpolated string or + concatenation that contains at least one non-constant fragment."""
    if expr.type == "interpolated_string_expression":
        return bool(dynamic_parts(expr, const_names, source_bytes))
    if expr.type == "binary_expression":
        op = expr.child_by_field_name("operator")
        if op is not None and node_text(op, source_bytes) == "+":
            return bool(dynamic_parts(expr, const_names, source_bytes))
    if expr.type == "parenthesized_expression":
        inner = [c for c in expr.children if c.is_named]
        return bool(inner) and is_string_building(inner[0], const_names, source_bytes)
    if expr.type == "invocation_expression" and _text_template_args(expr, source_bytes) is not None:
        return bool(dynamic_parts(expr, const_names, source_bytes))
    return False


def _branch_slots(node) -> dict[int, int]:
    """Branch containers above `node` -> id of the alternative holding it (if consequence/alternative,
    switch section, try body / catch / finally)."""
    out: dict[int, int] = {}
    child, p = node, node.parent
    while p is not None:
        t = p.type
        if t == "if_statement":
            cond = p.child_by_field_name("condition")
            if cond is None or cond.id != child.id:
                out[p.id] = child.id
        elif t == "switch_body" and child.type == "switch_section":
            out[p.id] = child.id
        elif t == "try_statement" and child.type in {"block", "catch_clause", "finally_clause"}:
            out[p.id] = child.id
        child, p = p, p.parent
    return out


def _in_sibling_branches(a, b) -> bool:
    """True when nodes a and b sit in different alternatives of one if / switch / try."""
    sa = _branch_slots(a)
    if not sa:
        return False
    return any(k in sa and sa[k] != v for k, v in _branch_slots(b).items())


# --------------------------------------------------------------------------------------
# Intra-procedural taint
# --------------------------------------------------------------------------------------

class PosDict(dict):
    """A taint map that also notes, for each name, the source position where it first became tainted (`pos`) and the
    span in which it was tainted before a clean rewrite removed it (`gone`). `cur` is the node being processed."""

    def __init__(self, *a, scope_id=None):
        super().__init__(*a)
        self.pos: dict = {}
        self.pos_node: dict = {}
        self.gone: dict = {}
        self.branch_clear: dict = {}  # name -> [(start, end)] spans where a clean rewrite inside a conditional branch applies
        self.cur = None
        self.scope_id = scope_id

    def __setitem__(self, k, v):
        if self.cur is not None and k not in self and k not in self.pos:
            self.pos[k], self.pos_node[k] = self.cur.start_byte, self.cur
        super().__setitem__(k, v)

    def setdefault(self, k, v=None):
        if k not in self:
            self[k] = v
        return self[k]

    def _note_removal(self, k):
        if self.cur is not None and k in self:
            # a name tainted from the start (parameter, field, outer scope) has no first-taint position: it was live from 0
            self.gone[k] = (dict.get(self, k), self.pos.get(k, 0), self.pos_node.get(k), self.cur.start_byte)

    def pop(self, k, *d):
        self._note_removal(k)
        return super().pop(k, *d)

    def __delitem__(self, k):
        self._note_removal(k)
        super().__delitem__(k)


class TaintAnalyzer:
    """Per-file cache of tainted local names per function-like scope."""
    _boundary = False

    def __init__(self, root, source_bytes: bytes, stored: bool = False):
        self.root = root
        self.src = source_bytes
        # stored=True adds values read back from the database (DbDataReader getters) as a second-order source.
        # Only the rules that opt in (XSS, LDAP, XPath) use such an analyzer, and report it as low.
        self.stored = stored
        self._cache: dict[tuple, dict[str, str]] = {}
        # The sink class being judged ("path", "redirect", "ssrf" or None = any other); a check clears taint only for
        # the classes it protects (CLEARS). origin_guard maps a stored / passed origin to the classes it was checked for.
        self.sink_kind: str | None = None
        self._lead = False  # evaluating "tainted data controls the START of the value" (URL scheme/host) instead of "anywhere"
        self.origin_guard: dict[str, frozenset] = {}
        # Same-file helper methods: name -> declarations. Used for (1) return summaries (which parameters flow
        # to the return value) and (2) call-site seeding (a helper's parameter is tainted when some caller in
        # this file passes request data in that position). Still single-file: nothing crosses files.
        self.methods: dict[str, list] = {}
        self.class_names: set[str] = set()
        self.webform_inputs: set[str] = set()
        # Class-aware index (methods by owning class, constructors, member types, base lists) so that a call is
        # resolved to the methods of the right class instead of every method with that name in the file.
        self.classes_by_name: dict[str, list] = {}
        self.methods_by_class: dict[int, dict[str, list]] = {}
        self.local_funcs: dict[str, list] = {}
        self.ctors: dict[int, list] = {}
        self.members: dict[int, dict[str, str]] = {}
        self.implementers: dict[str, list] = {}
        self.enum_names: set[str] = set()
        self._decl_cache: dict[int, dict[str, str]] = {}
        self._type_busy: set[int] = set()
        self.request_names: set[str] = set()
        self.xf = XF_STATE["active"]  # cross-file resolver (None: single-file behaviour)
        self.sql_flow = False  # SQL flow only: getter bodies and identity claims carry data (see _SqlFlow)
        self.source_members: dict[int, dict[str, str]] = {}  # request-bound members ([BindProperty], [FromQuery]...)
        for n in iter_nodes(root):
            if n.type in {"method_declaration", "local_function_statement"}:
                name = n.child_by_field_name("name")
                if name is not None:
                    nm = node_text(name, source_bytes)
                    self.methods.setdefault(nm, []).append(n)
                    if n.type == "local_function_statement":
                        self.local_funcs.setdefault(nm, []).append(n)
                    else:
                        owner = enclosing(n, CLASS_LIKE)
                        if owner is not None:
                            self.methods_by_class.setdefault(owner.id, {}).setdefault(nm, []).append(n)
            elif n.type == "constructor_declaration":
                owner = enclosing(n, CLASS_LIKE)
                if owner is not None:
                    self.ctors.setdefault(owner.id, []).append(n)
            elif n.type == "enum_declaration":
                name = n.child_by_field_name("name")
                if name is not None:
                    self.enum_names.add(node_text(name, source_bytes))
            elif n.type in CLASS_LIKE:
                name = n.child_by_field_name("name")
                if name is not None:
                    cname = node_text(name, source_bytes)
                    if n.type != "interface_declaration":
                        self.class_names.add(cname)
                    self.classes_by_name.setdefault(cname, []).append(n)
                    mem = self.members.setdefault(n.id, {})
                    for p in self._params(n):  # primary constructor parameters act as members
                        pn, pt = p.child_by_field_name("name"), p.child_by_field_name("type")
                        if pn is not None:
                            mem[node_text(pn, source_bytes)] = node_text(pt, source_bytes) if pt is not None else ""
                    for bl in n.children:
                        if bl.type == "base_list":
                            for b in bl.children:
                                if b.is_named:
                                    self.implementers.setdefault(type_core(node_text(b, source_bytes)), []).append(n)
            elif n.type == "parameter":
                pt, pn = n.child_by_field_name("type"), n.child_by_field_name("name")
                if pt is not None and pn is not None and type_core(node_text(pt, source_bytes)) in REQUEST_TYPES:
                    self.request_names.add(node_text(pn, source_bytes))
            elif n.type == "variable_declarator":
                nm = n.child_by_field_name("name") or next((c for c in n.children if c.type == "identifier"), None)
                init = [c for c in n.children if c.is_named and c is not nm]
                if nm is not None and init and init[-1].type == "member_access_expression" and node_text(
                        init[-1].child_by_field_name("name"), source_bytes) == "Request":
                    self.request_names.add(node_text(nm, source_bytes))  # var req = context.Request;
            elif n.type in {"field_declaration", "property_declaration"}:
                owner = enclosing(n, CLASS_LIKE)
                if owner is not None:
                    mem = self.members.setdefault(owner.id, {})
                    if n.type == "property_declaration":
                        nm_n, tp_n = n.child_by_field_name("name"), n.child_by_field_name("type")
                        if nm_n is not None and tp_n is not None:
                            pa = extract_attribute_names(n, source_bytes)
                            if pa & {"BindProperty", "BindPropertyAttribute", "FromQuery", "FromQueryAttribute", "FromRoute",
                                     "FromRouteAttribute", "FromForm", "FromFormAttribute", "FromHeader", "FromHeaderAttribute",
                                     "FromBody", "FromBodyAttribute", "SupplyParameterFromQuery", "SupplyParameterFromQueryAttribute",
                                     "SupplyParameterFromForm", "SupplyParameterFromFormAttribute"} and not SAFE_TYPE_RE.match(type_core(node_text(tp_n, source_bytes))):
                                self.source_members.setdefault(owner.id, {})[node_text(nm_n, source_bytes)] = (
                                    f"request-bound property '{node_text(nm_n, source_bytes)}'")
                        if nm_n is not None:
                            mem[node_text(nm_n, source_bytes)] = node_text(tp_n, source_bytes) if tp_n is not None else ""
                    else:
                        vd = next((c for c in n.children if c.type == "variable_declaration"), None)
                        tp_n = vd.child_by_field_name("type") if vd is not None else None
                        for d in (iter_nodes(vd) if vd is not None else ()):
                            if d.type == "variable_declarator":
                                nm_n = d.child_by_field_name("name") or next((x for x in d.children if x.type == "identifier"), None)
                                if nm_n is not None:
                                    ttxt = node_text(tp_n, source_bytes) if tp_n is not None else ""
                                    if ttxt == "var" or tp_n is not None and tp_n.type == "implicit_type":
                                        init = [c for c in d.children if c.is_named and c is not nm_n]
                                        ttxt = ""
                                        if init and init[-1].type == "object_creation_expression":
                                            ct = init[-1].child_by_field_name("type")
                                            ttxt = node_text(ct, source_bytes) if ct is not None else ""
                                    mem[node_text(nm_n, source_bytes)] = ttxt
                # WebForms input controls declared in the page class: their .Text / .Value is what the user typed
                decl = n.child_by_field_name("type") or next(
                    (c.child_by_field_name("type") for c in n.children if c.type == "variable_declaration"), None)
                if decl is not None and node_text(decl, source_bytes).split(".")[-1] in WEBFORMS_INPUT_TYPES:
                    for c in iter_nodes(n):
                        if c.type == "variable_declarator" or (c.type == "identifier" and c.parent is n):
                            nm = c.child_by_field_name("name") if c.type == "variable_declarator" else c
                            if nm is None and c.type == "variable_declarator":
                                nm = next((x for x in c.children if x.type == "identifier"), None)
                            if nm is not None:
                                self.webform_inputs.add(node_text(nm, source_bytes))
        self.prop_types: dict[str, set[str]] = {}
        for mem in self.members.values():
            for mname, mtype in mem.items():
                self.prop_types.setdefault(mname, set()).add(type_core(mtype))
        self._req_re = re.compile(r"(?<![\w.])(?:" + "|".join(sorted(map(re.escape, self.request_names))) + r")\s*\.\s*(?:Query|Form|"
                                  r"Headers|RouteValues|Cookies|Body|Path|QueryString|Params|RawUrl|PathInfo|Files|InputStream|"
                                  r"Content|RequestUri|ContentType|UserAgent)\b") if self.request_names else None
        self.field_seeds: dict[tuple, str] = {}  # (class node id, member name) -> origin of the data stored there
        self._fs_by_class: dict[int, dict[str, str]] = {}
        self.call_seeds: dict[tuple, str] = {}
        self._seeds_ready = not (self.methods or self.ctors or self.classes_by_name)
        self._ret_members: dict = {}
        self._ret_members: dict = {}
        self._summaries: dict[int, set[int]] = {}
        self._summary_busy: set[int] = set()
        self._src_summaries: dict[tuple, str | None] = {}
        self._src_busy: set[tuple] = set()

    # ---------------------------------------------------------------- same-file helpers
    @staticmethod
    def _params(method) -> list:
        plist = method.child_by_field_name("parameters") or next(
            (c for c in method.children if c.type == "parameter_list"), None)
        return [c for c in plist.children if c.type == "parameter"] if plist is not None else []

    # ---------------------------------------------------------------- call resolution (by class)
    def _call_parts(self, inv):
        """(method name, receiver node or None) of an invocation, through generic names and `?.`."""
        fn = inv.child_by_field_name("function")
        if fn is None:
            return None
        t = fn.type
        if t == "identifier":
            return node_text(fn, self.src), None
        if t == "generic_name":
            return node_text(fn, self.src).split("<")[0], None
        if t == "member_access_expression":
            nm, recv = fn.child_by_field_name("name"), fn.child_by_field_name("expression")
            if nm is None:
                return None
            return node_text(nm, self.src).split("<")[0], recv
        if t == "conditional_access_expression":
            recv = fn.child_by_field_name("condition")
            mb = next((c for c in fn.children if c.type == "member_binding_expression"), None)
            nm = mb.child_by_field_name("name") if mb is not None else None
            if nm is None:
                return None
            return node_text(nm, self.src).split("<")[0], recv
        return None

    def class_of(self, node):
        return enclosing(node, CLASS_LIKE)

    def _class_chain(self, cls, seen=None) -> list:
        """The class followed by its base classes declared in this file."""
        seen = seen if seen is not None else set()
        if cls.id in seen:
            return []
        seen.add(cls.id)
        out = [cls]
        for bl in cls.children:
            if bl.type != "base_list":
                continue
            for b in bl.children:
                if b.is_named:
                    for bc in self.classes_by_name.get(type_core(node_text(b, self.src)), []):
                        out.extend(self._class_chain(bc, seen))
        return out

    def _methods_in(self, cls, name: str) -> list:
        out = []
        for c in self._class_chain(cls):
            out.extend(self.methods_by_class.get(c.id, {}).get(name, []))
        return out

    def classes_for_type(self, tname: str) -> list:
        """Same-file classes a value of declared type `tname` can be: the class itself, or the implementers of an
        interface declared (or implemented) in this file."""
        out = []
        for c in self.classes_by_name.get(tname, []):
            out.append(c)
        out.extend(c for c in self.implementers.get(tname, []) if c not in out and c.type != "interface_declaration")
        return out

    @staticmethod
    def _is_ancestor(anc, node) -> bool:
        return anc.start_byte <= node.start_byte and node.end_byte <= anc.end_byte

    def _visible_local_funcs(self, inv, name: str) -> list:
        """Local functions called `name` that are in scope at `inv`: declared in a function (or at the top level)
        that contains the call; the innermost declaration wins."""
        out = []
        for f in self.local_funcs.get(name, []):
            owner = enclosing(f, FUNCTION_LIKE | {"compilation_unit"})
            if owner is None or owner.type == "compilation_unit" or self._is_ancestor(owner, inv):
                out.append((owner.start_byte if owner is not None else -1, f))
        if not out:
            return []
        deepest = max(o[0] for o in out)
        return [f for o, f in out if o == deepest]

    @staticmethod
    def _arity_ok(m, argc: int) -> bool:
        ps = TaintAnalyzer._params(m)
        plist = m.child_by_field_name("parameters") or next((c for c in m.children if c.type == "parameter_list"), None)
        variadic = plist is not None and "params " in node_text_cached(plist)
        if argc > len(ps) and not variadic:
            return False
        required = 0
        for p in ps:
            if p.child_by_field_name("name") is None:
                continue
            ptxt = "".join(c.text.decode("utf-8", "ignore") for c in p.children if c.type != "attribute_list")
            if "=" not in ptxt:
                required += 1
        return argc >= required

    def _local_callees(self, inv) -> list:
        """Same-file method declarations an invocation may call: resolved by class (own / base classes, `this.`,
        `Class.`, a receiver whose declared type is a class in this file), local functions in scope, arity-compatible."""
        parts = self._call_parts(inv)
        if parts is None:
            return []
        name, recv = parts
        if name not in self.methods:
            return []
        argc = len(call_arguments(inv))
        cands: list = []
        if recv is None:
            cands = self._visible_local_funcs(inv, name)
            if not cands:
                cls = self.class_of(inv)
                while cls is not None and not cands:
                    cands = self._methods_in(cls, name)
                    cls = self.class_of(cls)
        else:
            rt = node_text(recv, self.src)
            if rt in {"this", "base"}:
                cls = self.class_of(inv)
                if cls is not None:
                    chain = self._class_chain(cls)
                    if rt == "base":
                        chain = chain[1:]
                    for c in chain:
                        cands.extend(self.methods_by_class.get(c.id, {}).get(name, []))
            elif rt in self.classes_by_name and self._decl_type(rt, inv) is None:
                for c in self.classes_by_name[rt]:
                    cands.extend(self._methods_in(c, name))
            else:
                tn = self.expr_type(recv, inv)
                if tn:
                    for c in self.classes_for_type(tn):
                        cands.extend(self._methods_in(c, name))
        seen, out = set(), []
        for m in cands:
            if m.id not in seen and self._arity_ok(m, argc):
                seen.add(m.id)
                out.append(m)
        return out

    def ctor_callees(self, creation) -> list:
        """Same-file constructors (or the class itself for a primary constructor) a `new T(...)` may run."""
        ct = creation.child_by_field_name("type")
        tn = type_core(node_text(ct, self.src)) if ct is not None else ""
        if not tn and creation.type == "implicit_object_creation_expression":
            vd = creation.parent
            decl = vd.parent if vd is not None else None
            tp = decl.child_by_field_name("type") if decl is not None and decl.type == "variable_declaration" else None
            tn = type_core(node_text(tp, self.src)) if tp is not None and tp.type != "implicit_type" else ""
        if not tn:
            return []
        argc = len(call_arguments(creation))
        out = []
        for c in self.classes_by_name.get(tn, []):
            if c.type == "interface_declaration":
                continue
            ctors = self.ctors.get(c.id, [])
            if self._params(c) and self._arity_ok(c, argc):
                out.append(c)
            out.extend(k for k in ctors if self._arity_ok(k, argc))
        return out

    # ---------------------------------------------------------------- declared types (single file)
    def _scope_decls(self, scope) -> dict[str, str]:
        """name -> declared type text for the parameters and locals of one function (nested functions excluded).
        `var x = new T()` gives T; other `var` and ambiguous redeclarations give ''."""
        got = self._decl_cache.get(scope.id)
        if got is not None:
            return got
        out: dict[str, str] = {}
        self._decl_cache[scope.id] = out

        def put(name: str, tp: str):
            out[name] = tp if name not in out or out[name] == tp else ""

        plist = scope.child_by_field_name("parameters") or next((c for c in scope.children if c.type == "parameter_list"), None)
        if plist is not None:
            for p in plist.children:
                if p.type == "parameter":
                    pn, pt = p.child_by_field_name("name"), p.child_by_field_name("type")
                    if pn is not None:
                        put(node_text(pn, self.src), node_text(pt, self.src) if pt is not None else "")
                elif p.type == "identifier":
                    put(node_text(p, self.src), "")
        if plist is not None and plist.type in {"implicit_parameter", "identifier"}:
            put(node_text(plist, self.src), "")
        body = scope.child_by_field_name("body") or scope
        for n in iter_nodes(body, FUNCTION_LIKE):
            if n is not body and n.type in FUNCTION_LIKE:
                continue
            t = n.type
            if t == "variable_declarator":
                nm = n.child_by_field_name("name") or next((c for c in n.children if c.type == "identifier"), None)
                decl = n.parent
                tp = decl.child_by_field_name("type") if decl is not None and decl.type == "variable_declaration" else None
                if nm is None:
                    continue
                ttxt = node_text(tp, self.src) if tp is not None and tp.type != "implicit_type" else ""
                if not ttxt:
                    init = [c for c in n.children if c.is_named and c is not nm and c.type != "bracketed_argument_list"]
                    if init:
                        ttxt = self._init_type(init[-1], n)
                put(node_text(nm, self.src), ttxt)
            elif t == "foreach_statement":
                left, tp = n.child_by_field_name("left"), n.child_by_field_name("type")
                if left is not None and left.type == "identifier":
                    put(node_text(left, self.src), node_text(tp, self.src) if tp is not None and tp.type != "implicit_type" else "")
            elif t in {"declaration_pattern", "declaration_expression", "catch_declaration"}:
                nm, tp = n.child_by_field_name("name"), n.child_by_field_name("type")
                if nm is not None:
                    put(node_text(nm, self.src), node_text(tp, self.src) if tp is not None and tp.type != "implicit_type" else "")
        return out

    def _init_type(self, init, at) -> str:
        t = init.type
        if t == "object_creation_expression":
            ct = init.child_by_field_name("type")
            return node_text(ct, self.src) if ct is not None else ""
        if t in {"cast_expression"}:
            ct = init.child_by_field_name("type")
            return node_text(ct, self.src) if ct is not None else ""
        if t == "with_expression":  # `c with { X = 1 }` has the type of `c`
            first = next((c for c in init.children if c.is_named), None)
            return (self.expr_type(first, at) or "") if first is not None else ""
        if t == "as_expression":
            r = init.child_by_field_name("right")
            return node_text(r, self.src) if r is not None else ""
        if t in {"parenthesized_expression", "await_expression", "postfix_unary_expression"}:
            inner = [c for c in init.children if c.is_named]
            if inner:
                tt = self._init_type(inner[0], at)
                if t == "await_expression" and tt:
                    m = re.match(r"^(?:Task|ValueTask)<(.+)>$", tt.strip())
                    return m.group(1) if m else ""
                return tt
        if t == "invocation_expression" and init.id not in self._type_busy:
            self._type_busy.add(init.id)
            try:
                ms = self._local_callees(init)
                rts = {node_text(m.child_by_field_name("returns"), self.src) for m in ms if m.child_by_field_name("returns") is not None}
                if len(rts) == 1:
                    return rts.pop()
            finally:
                self._type_busy.discard(init.id)
        return ""

    def _decl_type(self, name: str, at) -> str | None:
        """Declared type (core name) of the local / parameter / member `name` visible at `at`, else None."""
        scope = enclosing(at, FUNCTION_LIKE) if at.type not in FUNCTION_LIKE else at
        while scope is not None:
            d = self._scope_decls(scope)
            if name in d:
                return type_core(d[name]) or None
            scope = enclosing(scope, FUNCTION_LIKE)
        cls = self.class_of(at)
        while cls is not None:
            for c in self._class_chain(cls):
                tp = self.members.get(c.id, {}).get(name)
                if tp is not None:
                    return type_core(tp) or None
            cls = self.class_of(cls)
        return None

    def expr_type(self, expr, at) -> str | None:
        """Declared type (core name) of an expression when it can be told from this file alone."""
        t = expr.type
        txt = node_text(expr, self.src)
        if txt == "this":
            cls = self.class_of(at)
            return node_text(cls.child_by_field_name("name"), self.src) if cls is not None and cls.child_by_field_name("name") is not None else None
        if t == "identifier":
            return self._decl_type(txt, at)
        if t == "member_access_expression":
            recv, nm = expr.child_by_field_name("expression"), expr.child_by_field_name("name")
            if recv is None or nm is None:
                return None
            name = node_text(nm, self.src)
            if node_text(recv, self.src) == "this":
                return self._decl_type(name, at) if self.class_of(at) is not None else None
            rtn = self.expr_type(recv, at)
            for c in (self.classes_for_type(rtn) if rtn else []):
                for cc in self._class_chain(c):
                    tp = self.members.get(cc.id, {}).get(name)
                    if tp:
                        return type_core(tp) or None
            return None
        if t in {"object_creation_expression", "cast_expression", "as_expression", "invocation_expression"}:
            return type_core(self._init_type(expr, at)) or None
        if t in {"parenthesized_expression", "await_expression", "postfix_unary_expression"}:
            return type_core(self._init_type(expr, at)) or None
        return None

    def _collect_writes(self) -> list:
        """Every store into a member of a same-file class: `this.x = e`, `x = e`, `obj.X = e`, `new C { X = e }`,
        `x[k] = e`, `x.Add(e)`. Each entry is (scope, [(class id, member)], value expr, node)."""
        out = []

        def targets(cls, name):
            if cls is None:
                return []
            for c in self._class_chain(cls):
                if name in self.members.get(c.id, {}):
                    return [(c.id, name)]
            return []

        for n in iter_nodes(self.root):
            t = n.type
            if t == "assignment_expression":
                left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
                if left is None or right is None:
                    continue
                if left.type == "element_access_expression":
                    left = left.child_by_field_name("expression")
                    if left is None:
                        continue
                scope = self.scope_of(n)
                if scope is None:
                    continue
                tg = []
                if left.type == "identifier" or (left.type == "member_access_expression" and node_text(
                        left.child_by_field_name("expression"), self.src) in {"this", "base"}):
                    nm = node_text(left, self.src).removeprefix("this.").removeprefix("base.")
                    if left.type == "member_access_expression" or not self._is_local(nm, n):
                        tg = targets(self.class_of(n), nm)
                elif left.type == "member_access_expression":
                    recv, mn = left.child_by_field_name("expression"), left.child_by_field_name("name")
                    tn = self.expr_type(recv, n) if recv is not None else None
                    for c in (self.classes_for_type(tn) if tn else []):
                        tg.extend(targets(c, node_text(mn, self.src)))
                if tg:
                    out.append((scope, tg, right, n))
            elif t in {"object_creation_expression", "implicit_object_creation_expression"}:
                init = t == "object_creation_expression" and n.child_by_field_name("initializer") or next(
                    (c for c in n.children if c.type == "initializer_expression"), None)
                if init is None:
                    continue
                scope = self.scope_of(n)
                ct = n.child_by_field_name("type")
                tn = type_core(node_text(ct, self.src)) if ct is not None else None
                if scope is None or not tn:
                    continue
                for a in init.children:
                    if a.type == "assignment_expression":
                        l, r = a.child_by_field_name("left"), a.child_by_field_name("right")
                        if l is not None and r is not None and l.type == "identifier":
                            tg = []
                            for c in self.classes_for_type(tn):
                                tg.extend(targets(c, node_text(l, self.src)))
                            if tg:
                                out.append((scope, tg, r, a))
            elif t == "invocation_expression":
                fn = n.child_by_field_name("function")
                if fn is None or fn.type != "member_access_expression":
                    continue
                if node_text(fn.child_by_field_name("name"), self.src).split("<")[0] not in COLLECTION_ADDS | BUILDER_APPENDS:
                    continue
                recv = fn.child_by_field_name("expression")
                path = self._path(recv) if recv is not None else None
                scope = self.scope_of(n)
                if scope is None or not path or len(path) != 1 or self._is_local(path[0], n):
                    continue
                tg = targets(self.class_of(n), path[0])
                for a in call_arguments(n) if tg else []:
                    out.append((scope, tg, a, n))
        return out

    def _is_local(self, name: str, at) -> bool:
        scope = enclosing(at, FUNCTION_LIKE) if at.type not in FUNCTION_LIKE else at
        while scope is not None:
            if name in self._scope_decls(scope):
                return True
            scope = enclosing(scope, FUNCTION_LIKE)
        return False

    def _ensure_seeds(self):
        if self._seeds_ready:
            return
        self._seeds_ready = True  # set first: tainted() below must not re-enter
        calls = []
        for n in iter_nodes(self.root):
            if n.type == "invocation_expression":
                cs = self._local_callees(n)
            elif n.type in {"object_creation_expression", "implicit_object_creation_expression"}:
                cs = self.ctor_callees(n)
            else:
                continue
            if cs:
                calls.append((n, cs))
        writes = self._collect_writes()
        primaries = [(c, [node_text(p.child_by_field_name("name"), self.src) for p in self._params(c)])
                     for cs in self.classes_by_name.values() for c in cs if self._params(c)]
        for cid, mem in self.source_members.items():
            for nm, o in mem.items():
                self.field_seeds[(cid, nm)] = o
        static_seeds = dict(self.field_seeds)
        self._fs_by_class = {}
        for (cid, nm), o in static_seeds.items():
            self._fs_by_class.setdefault(cid, {})[nm] = o
        saved_kind, self.sink_kind = self.sink_kind, None
        self._summaries.clear()
        for _ in range(5):  # small fixed point: helper -> helper chains, field stores
            self._cache.clear()
            self._src_summaries.clear()
            self._summaries.clear()
            if self.xf is not None:
                self.xf._cv.clear()  # seeds change between rounds: earlier readings of calls are stale
            seeds: dict[tuple, str] = {}
            seed_notes: dict[tuple, list] = {}
            for inv, callees in calls:
                scope = self.scope_of(inv)
                if scope is None:
                    continue
                t = self.tainted(scope)
                args = call_arguments(inv)
                name = invocation_name(inv, self.src)[1] if inv.type == "invocation_expression" else "new " + type_core(
                    node_text(inv.child_by_field_name("type"), self.src) if inv.child_by_field_name("type") is not None else "")
                for m in callees:
                    for i, a in enumerate(args):
                        o = self.expr_taint(a, t)
                        if o:
                            seed_notes.setdefault((m.id, i), []).append(
                                (f"{o} -> passed to {name}() at line {line_of(inv)}", self._cleared_kinds(a, scope)))
            for key, notes in seed_notes.items():
                seeds[key] = self._pick_seed(notes)
            if self.xf is not None and self.xf.marker:  # summary build: every parameter of every reachable method carries a marker
                for k, v in self.xf.marker_seeds(self).items():
                    seeds.setdefault(k, v)
            fseeds: dict[tuple, str] = dict(static_seeds)
            fnotes: dict[tuple, list] = {}
            for scope, tg, expr, node in writes:
                o = self.expr_taint(expr, self.tainted(scope))
                if o:
                    cl = self._cleared_kinds(expr, scope)
                    for key in tg:
                        fnotes.setdefault(key, []).append((o, cl))
            for key, notes in fnotes.items():
                if key not in fseeds:
                    fseeds[key] = self._pick_seed(notes)
            for cls, pnames in primaries:
                for i, pn in enumerate(pnames):
                    if (cls.id, i) in seeds:
                        fseeds.setdefault((cls.id, pn), seeds[(cls.id, i)])
            if seeds == self.call_seeds and fseeds == self.field_seeds:
                break
            self.call_seeds, self.field_seeds = seeds, fseeds
            self._fs_by_class = {}
            for (cid, nm), o in fseeds.items():
                self._fs_by_class.setdefault(cid, {})[nm] = o
        self._cache.clear()
        self._src_summaries.clear()
        self._summaries.clear()
        if self.xf is not None:
            self.xf._cv.clear()
        self.sink_kind = saved_kind

    def _pick_seed(self, notes: list) -> str:
        """One origin for a seeded field / parameter. If every write was checked for some sink classes, the origin is
        marked with their intersection; a single unchecked write keeps the plain origin (unknown stays tainted)."""
        common = None
        for _, cl in notes:
            common = cl if common is None else common & cl
        text = notes[0][0]
        if common:
            text = f"{text} (checked before it was stored for: {', '.join(sorted(common))})"
            self.origin_guard[text] = frozenset(common)
        return text

    def returns_param(self, method) -> set[int]:
        """Indexes of parameters whose data can reach this method's return value."""
        skey = (method.id, self.sink_kind)
        if skey in self._summaries:
            return self._summaries[skey]
        if skey in self._summary_busy:
            return set()
        self._summary_busy.add(skey)
        out: set[int] = set()
        body = method.child_by_field_name("body") or next(
            (c for c in method.children if c.type == "arrow_expression_clause"), None)
        if body is not None:
            for i, prm in enumerate(self._params(method)):
                pname = prm.child_by_field_name("name")
                if pname is None:
                    continue
                taint = {node_text(pname, self.src): "#param"}
                self._propagate(body, taint, "any")
                rets = [body] if body.type == "arrow_expression_clause" else [
                    r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
                for r in rets:
                    vals = [c for c in r.children if c.is_named]
                    if vals and self.expr_taint(vals[-1], taint):
                        out.add(i)
                        if vals[-1].type == "identifier":  # only some members of the returned local carry the parameter
                            nm = node_text(vals[-1], self.src)
                            members = sorted({k[len(nm) + 1:].split(".")[0] for k in taint if k.startswith(nm + ".")})
                            if nm not in taint and members:
                                self._ret_members[(method.id, self.sink_kind, i)] = members
                        break
            if out and self._neutralises(method, body):
                out = set()
        self._summary_busy.discard(skey)
        self._summaries[skey] = out
        return out

    def _neutralises(self, method, body) -> bool:
        """Positive proof from the helper's own body that it neutralises the sink class being judged: the body names the
        sink class's metacharacters in string literals and works on them (Replace / Contains / IndexOfAny / ...).
        LDAP filter: `*`, `(` and `)` (RFC 4515)."""
        meta = LDAP_META if self.sink_kind == "ldap" else None
        if meta is None:
            return False
        lits = "".join(node_text(n, self.src) for n in iter_nodes(body) if n.type in {"string_literal", "verbatim_string_literal", "character_literal", "string_literal_content"})
        if not all(ch in lits for ch in meta):
            return False
        return any(n.type == "invocation_expression" and invocation_name(n, self.src)[1] in NEUTRALISING_CALLS for n in iter_nodes(body))

    def scope_of(self, node):
        return enclosing(node, FUNCTION_LIKE)

    def tainted(self, scope, mode: str = "any", own: bool = False) -> dict[str, str]:
        """Map local name -> origin, for names tainted at any point in this scope.

        mode="any":     tainted data anywhere in the value (SQL, command line, path, HTML).
        mode="leading": tainted data controls the START of the value (scheme/host of a URL), used for
                        SSRF and open redirect, where a fixed origin + tainted query string is not exploitable.
        """
        if scope is None:
            return {}
        self._ensure_seeds()
        key = (scope.id, mode, self.sink_kind, own)
        if key in self._cache:
            return self._cache[key]
        parent_scope = self.scope_of(scope)
        taint = dict(self.tainted(parent_scope, mode, own)) if parent_scope is not None else {}
        if parent_scope is None and self._fs_by_class:
            cls = self.class_of(scope)
            if cls is not None:
                shadow = self._scope_decls(scope)
                for c in self._class_chain(cls):
                    for nm, o in self._fs_by_class.get(c.id, {}).items():
                        if nm not in shadow:
                            taint.setdefault(nm, o)
        taint.update(self._seed_params(scope, call_site=not own))
        if scope.type == "lambda_expression":
            taint.update(self._callback_params(scope, taint, mode))
            taint.update(self._delegate_params(scope, taint, mode))
        taint = PosDict(taint, scope_id=scope.id)  # remembers where each name became (and stopped being) tainted
        self._cache[key] = taint  # provisional, guards recursion
        body = scope.child_by_field_name("body") or scope
        self._propagate(body, taint, mode)
        taint.cur = None
        self._cache[key] = taint
        return taint

    def _timing(self, expr, taint, name: str, hit):
        """Position-aware view of a local: a use that comes before the first tainted assignment (outside any loop
        that contains it) is still clean; a use between a tainted assignment and the clean rewrite that ends the flow
        is tainted even though the end-of-scope state is clean. Closures and other functions keep the plain state."""
        if not isinstance(taint, PosDict):
            return hit
        sc = self.scope_of(expr)
        if sc is None or sc.id != taint.scope_id:
            return hit
        use = expr.start_byte
        if hit and name in taint.branch_clear and any(a <= use < b for a, b in taint.branch_clear[name]):
            return None  # inside the branch that rewrote it with a clean value
        if hit:
            pos = taint.pos.get(name)
            if pos is not None and use < pos and not self._shares_loop(expr, taint.pos_node[name]):
                return None
            return hit
        gone = taint.gone.get(name)
        if gone and gone[1] <= use < gone[3] and not (use < gone[1]):
            return gone[0]
        return hit

    @staticmethod
    def _shares_loop(a, b) -> bool:
        loops = {"for_statement", "foreach_statement", "while_statement", "do_statement"}
        x = a.parent
        mine = set()
        while x is not None and x.type not in FUNCTION_LIKE:
            if x.type in loops:
                mine.add(x.id)
            x = x.parent
        y = b.parent
        while y is not None and y.type not in FUNCTION_LIKE:
            if y.id in mine:
                return True
            y = y.parent
        return False

    def _propagate(self, body, taint: dict, mode: str):
        sites: dict[str, object] = {}  # name -> node that last tainted it (for branch-union decisions)
        for n in iter_nodes(body, FUNCTION_LIKE):
            if n is not body and n.type in FUNCTION_LIKE:
                continue
            if isinstance(taint, PosDict):
                taint.cur = n
            if n.type == "variable_declarator":
                name = n.child_by_field_name("name")
                vals = [c for c in n.children if c.is_named and c is not name and c.type != "bracketed_argument_list"]
                if name is None:
                    pat = next((c for c in n.children if c.type == "tuple_pattern"), None)  # var (a, b) = ...
                    if pat is not None and vals:
                        self._deconstruct(taint, [c for c in pat.children if c.is_named], vals[-1], mode, n, sites)
                    continue
                if not vals:
                    continue
                self._carry_outs(vals[-1], taint, sites, mode)
                self._assign(taint, node_text(name, self.src), vals[-1], mode, n, sites)
            elif n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                right = n.child_by_field_name("right")
                if left is None or right is None:
                    continue
                if left.type == "tuple_expression":  # (a, b) = ...
                    targets = [next((c for c in a.children if c.is_named), None) for a in left.children if a.type == "argument"]
                    targets = [t.children[-1] if t is not None and t.type == "declaration_expression" else t for t in targets]
                    self._deconstruct(taint, targets, right, mode, n, sites)
                    continue
                self._carry_outs(right, taint, sites, mode)
                op = n.child_by_field_name("operator")
                optxt = node_text(op, self.src) if op is not None else "="
                key, container = self._target_key(left)
                if key is None:
                    continue
                if optxt != "=" or container:  # += / ??= / m[k] = v: tainted data joins, a clean value never clears
                    origin = None if mode == "leading" and optxt not in {"??=", "="} else (
                        self.leading_taint(right, taint) if mode == "leading" else self.expr_taint(right, taint))
                    if origin:
                        taint[key] = origin
                        sites[key] = n
                else:
                    self._assign(taint, key, right, mode, n, sites)
            elif n.type == "foreach_statement":
                left = n.child_by_field_name("left")
                right = n.child_by_field_name("right")
                if left is not None and right is not None and left.type == "identifier":
                    self._assign(taint, node_text(left, self.src), right, "any", n, sites)
                elif left is not None and right is not None and left.type == "tuple_pattern":
                    names = [c for c in left.children if c.type == "identifier"]
                    origin = self.expr_taint(right, taint)
                    for nm in names:
                        key = node_text(nm, self.src)
                        if origin:
                            taint[key] = origin
                        else:
                            taint.pop(key, None)
            elif n.type == "invocation_expression":
                self._builder_append(n, taint, sites, mode)
                if mode == "any":
                    self._out_carry(n, taint, sites)

    # ---------------------------------------------------------------- member / field paths
    def _path(self, expr) -> list[str] | None:
        """`a`, `this.a`, `a.b.c` as a name path (no calls / indexers), `this` dropped; None for anything else."""
        t = expr.type
        if t == "identifier":
            return [node_text(expr, self.src)]
        if t == "member_access_expression":
            recv, nm = expr.child_by_field_name("expression"), expr.child_by_field_name("name")
            if recv is None or nm is None or nm.type != "identifier":
                return None
            rt = node_text(recv, self.src)
            if rt in {"this", "base"}:
                return [node_text(nm, self.src)]
            inner = self._path(recv)
            if inner is None or len(inner) >= 3:
                return None
            return inner + [node_text(nm, self.src)]
        if t in {"parenthesized_expression", "postfix_unary_expression"}:
            inner = [c for c in expr.children if c.is_named]
            return self._path(inner[0]) if inner else None
        return None

    def _target_key(self, left):
        """(taint key, is_container) of an assignment target: `x`, `this._x`, `dto.X` or, for `m[k] = v`, the
        container `m` (an element write taints the container, it never clears it)."""
        if left.type == "element_access_expression":
            inner = left.child_by_field_name("expression")
            path = self._path(inner) if inner is not None else None
            return (".".join(path) if path and len(path) <= 2 else None), True
        path = self._path(left)
        return (".".join(path) if path else None), False

    @staticmethod
    def _lookup(path: list[str], taint: dict[str, str]) -> str | None:
        """Taint of `a.b.c`: the member itself, a tainted parent object, or (the object used whole) any tainted member."""
        key = ".".join(path)
        hit = taint.get(key)
        if hit:
            return hit
        for i in range(len(path) - 1, 0, -1):
            hit = taint.get(".".join(path[:i]))
            if hit:
                if MEMBERS_MARK in hit:  # the object came back from a helper with only some members tainted
                    only = hit.split(MEMBERS_MARK, 1)[1].split(")", 1)[0].split(",")
                    if path[i] not in only:
                        continue
                return hit
        pre = key + "."
        for k, v in taint.items():
            if k.startswith(pre):
                return v
        return None

    def _clear_members(self, taint: dict, name: str, sites: dict | None = None):
        pre = name + "."
        for k in [k for k in taint if k.startswith(pre)]:
            del taint[k]
            if sites is not None:
                sites.pop(k, None)

    def _carry_outs(self, expr, taint: dict, sites: dict, mode: str):
        """`var x = d.TryGetValue(k, out var v) ? v : ""`: the `out` variable exists before the value is read."""
        if mode == "any":
            for inv in iter_nodes(expr, FUNCTION_LIKE):
                if inv.type == "invocation_expression":
                    self._out_carry(inv, taint, sites)

    def _out_carry(self, inv, taint: dict, sites: dict):
        """`bag.TryGetValue(k, out var v)` / `root.TryGetProperty("p", out var v)` on tainted data: `v` is tainted."""
        recv, name = invocation_name(inv, self.src)
        if name not in OUT_CARRIERS:
            return
        fn = inv.child_by_field_name("function")
        base = fn.child_by_field_name("expression") if fn is not None and fn.type == "member_access_expression" else None
        origin = self.expr_taint(base, taint) if base is not None else None
        if not origin and self.xf is not None and name == "TryGetValue" and base is not None and call_arguments(inv) and (
                self.xf.http_items(self, base)):
            origin = self.xf.items_origin(self, call_arguments(inv)[0])  # HttpContext.Items.TryGetValue(key, out var v)
        if not origin:
            return
        for a in iter_nodes(inv.child_by_field_name("arguments") or inv):
            if a.type == "argument" and re.match(r"\s*out\b", node_text(a, self.src)):
                kids = [c for c in a.children if c.is_named]
                tgt = kids[-1] if kids else None
                if tgt is not None and tgt.type == "declaration_expression":
                    tgt = tgt.children[-1]
                if tgt is not None and tgt.type == "identifier":
                    key = node_text(tgt, self.src)
                    taint[key] = origin
                    sites[key] = inv

    def _builder_append(self, inv, taint: dict, sites: dict, mode: str = "any"):
        """`sb.Append(x)` / `sb.AppendFormat(fmt, x)` / `sb.Append(a).Append(b)` / `list.Add(x)` / `Session.SetString(k, x)`:
        the builder or collection takes the taint of what is added (it is never untainted by a later clean add). In the
        leading reading a builder is tainted only when the first thing put into it is the tainted value."""
        fn = inv.child_by_field_name("function")
        if fn is None or fn.type != "member_access_expression":
            return
        name = node_text(fn.child_by_field_name("name"), self.src).split("<")[0]
        store = name in STORE_SETS
        if name not in BUILDER_APPENDS and name not in COLLECTION_ADDS and not store:
            return
        root = fn.child_by_field_name("expression")
        chain = [inv]
        while root is not None and root.type == "invocation_expression":  # sb.Append(a).Append(b)
            rfn = root.child_by_field_name("function")
            if rfn is None or rfn.type != "member_access_expression" or node_text(
                    rfn.child_by_field_name("name"), self.src) not in BUILDER_APPENDS:
                return
            chain.append(root)
            root = rfn.child_by_field_name("expression")
        if root is None:
            return
        if self.sink_kind == "xss" and name in {"Append", "AppendLine"} and node_text(root, self.src).endswith("InnerHtml"):
            return  # TagBuilder.InnerHtml.Append(string) HTML-encodes; only AppendHtml writes markup
        par = inv.parent
        if len(chain) >= 1 and par is not None and par.type == "member_access_expression" and par.parent is not None and \
                par.parent.type == "invocation_expression" and par.parent.child_by_field_name("function") is par and \
                node_text(par.child_by_field_name("name"), self.src) in BUILDER_APPENDS and mode == "leading":
            return  # an inner link of a chain: the outermost call walks the whole chain in order
        path = self._path(root)
        if not path or len(path) > 2 or (len(path) == 2 and name in COLLECTION_ADDS):
            return
        if store and not (path[-1] in {"Session", "TempData", "ViewData", "Items", "Cache"} or "session" in path[-1].lower()):
            return
        key = ".".join(path)
        if mode == "leading":
            if name in BUILDER_APPENDS:
                for link in reversed(chain):  # source order: the innermost call ran first
                    if key + "#lit" in taint:
                        return
                    args = call_arguments(link)
                    for a in (args[:1] if name != "AppendFormat" else args[:2]):
                        lit = a.type in STRING_NODES and a.type != "interpolated_string_expression"
                        origin = self.leading_taint(a, taint)
                        if origin:
                            taint[key] = origin
                            sites[key] = link
                            return
                        text = node_text(a, self.src).strip('@$"').strip() if lit else None
                        if text is None or (text and not SCHEME_ONLY_RE.match(text)):
                            taint[key + "#lit"] = "text before"  # something other than the value comes first
                return
            for a in call_arguments(inv)[-1:] if store else call_arguments(inv):
                origin = self.leading_taint(a, taint)
                if origin:
                    taint[key] = origin
                    sites[key] = inv
                    return
            return
        for a in (call_arguments(inv)[-1:] if store else call_arguments(inv)):
            origin = self.expr_taint(a, taint)
            if origin:
                taint[key] = origin
                sites[key] = inv
                return

    def _deconstruct(self, taint: dict, targets: list, value, mode: str, node, sites: dict):
        """`var (a, b) = value` / `(a, b) = value`: each name takes the taint of its own element only."""
        for i, tgt in enumerate(targets):
            if tgt is None or tgt.type != "identifier":
                continue  # discards, nested patterns, members: not tracked
            elems = tuple_elements(value, i, len(targets))
            leading = mode == "leading"
            origin = next((o for e in elems if (o := (self.leading_taint(e, taint) if leading else self.expr_taint(e, taint)))), None)
            name = node_text(tgt, self.src)
            if origin:
                taint[name] = origin
                sites[name] = node
            elif name in taint and sites.get(name) is not None and _in_sibling_branches(sites[name], node):
                continue
            else:
                taint.pop(name, None)
                sites.pop(name, None)

    def _object_members(self, value, taint: dict, mode: str = "any"):
        """`new T(args) { A = x, B = y }`: (origin of the constructor arguments, {member: origin}) when the value is an
        object creation with a member initializer or a same-file positional record; else None."""
        if value.type not in {"object_creation_expression", "implicit_object_creation_expression"}:
            return None
        ev = self.leading_taint if mode == "leading" else self.expr_taint
        args = call_arguments(value)
        callees = self.ctor_callees(value) if args else []
        init = value.child_by_field_name("initializer") or next((c for c in value.children if c.type == "initializer_expression"), None)
        members: dict[str, str] = {}
        has_init = False
        if init is not None:
            for a in init.children:
                if a.type == "assignment_expression":
                    left, right = a.child_by_field_name("left"), a.child_by_field_name("right")
                    if left is not None and right is not None and left.type == "identifier":
                        has_init = True
                        o = ev(right, taint)
                        if o:
                            members[node_text(left, self.src)] = o
                elif a.is_named:
                    return None  # collection initializer: the whole value carries it
        positional = len(callees) == 1 and callees[0].type in {"record_declaration", "record_struct_declaration", "class_declaration",
                                                              "struct_declaration"} and self._params(callees[0]) and not self.ctors.get(callees[0].id)
        arg_origin = None
        if positional:
            for i, (a, prm) in enumerate(zip(args, self._params(callees[0]))):
                o = ev(a, taint)
                pn = prm.child_by_field_name("name")
                if o and pn is not None:
                    members.setdefault(node_text(pn, self.src), o)
        elif args:
            arg_origin = next((o for a in args if (o := ev(a, taint))), None)
        if not has_init and not positional:
            return None
        return arg_origin, members

    def _assign(self, taint: dict, name: str, value, mode: str = "any", node=None, sites: dict | None = None):
        if mode == "leading" and "." not in name:
            taint.pop(name + "#lit", None)
            if value.type in {"object_creation_expression", "implicit_object_creation_expression"}:
                ct = value.child_by_field_name("type")
                cargs = call_arguments(value)
                if ct is not None and node_text(ct, self.src).split(".")[-1] == "StringBuilder" and cargs and cargs[0].type in STRING_NODES:
                    text = node_text(cargs[0], self.src).strip('@$"').strip()
                    if text and not SCHEME_ONLY_RE.match(text):
                        taint[name + "#lit"] = "text before"  # the builder starts with fixed text
        if "." not in name:
            om = self._object_members(value, taint, mode)
            if om is not None:
                arg_origin, members = om
                self._clear_members(taint, name, sites)
                if arg_origin:
                    taint[name] = arg_origin
                elif name in taint and not (sites is not None and sites.get(name) is not None and node is not None
                                            and _in_sibling_branches(sites[name], node)):
                    taint.pop(name, None)
                for m, o in members.items():
                    taint[f"{name}.{m}"] = o
                    if sites is not None:
                        sites[f"{name}.{m}"] = node
                if sites is not None and (arg_origin or members):
                    sites[name] = node
                return
        origin = self.leading_taint(value, taint) if mode == "leading" else self.expr_taint(value, taint)
        if origin:
            if "." not in name:
                self._clear_members(taint, name, sites)
            taint[name] = origin
            if sites is not None:
                sites[name] = node
        else:
            # A clean assignment in one branch (else / other case / catch) must not erase taint another
            # branch of the same if / switch / try may have set: taint is the union over branches.
            site = sites.get(name) if sites is not None else None
            if site is not None and node is not None and name in taint and _in_sibling_branches(site, node):
                return
            if "." not in name and name in taint and node is not None:
                br = self._conditional_branch(node)
                if br is not None and not self._default_after_check(br, name):
                    # a clean rewrite on one path only (`if (empty) x = "/home";`): the other path still carries the value
                    if isinstance(taint, PosDict):
                        taint.branch_clear.setdefault(name, []).append((node.start_byte, br[0].end_byte))
                    return
            taint.pop(name, None)
            if "." not in name:
                self._clear_members(taint, name, sites)
            if sites is not None:
                sites.pop(name, None)

    def _in_background_worker(self, node) -> bool:
        """The node sits in a hosted worker (a BackgroundService / IHostedService subclass, or an ExecuteAsync loop)."""
        cls = self.class_of(node)
        if cls is None:
            return False
        for c in self._class_chain(cls):
            for bl in c.children:
                if bl.type == "base_list" and any(type_core(node_text(b, self.src)) in WORKER_BASES for b in bl.children if b.is_named):
                    return True
        return False

    def _conditional_branch(self, node):
        """(branch node, owning if_statement or None) when `node` sits in a branch that runs only on some paths:
        an if / else arm, a switch section, a loop body or a catch clause (below the enclosing function)."""
        anc = node
        while anc is not None and anc.parent is not None and anc.type not in FUNCTION_LIKE:
            p = anc.parent
            if p.type == "if_statement" and anc.id in {getattr(x, "id", -1) for x in (
                    p.child_by_field_name("consequence"), p.child_by_field_name("alternative"))}:
                return anc, p
            if anc.type in {"switch_section", "catch_clause"}:
                return anc, None
            if p.type in {"for_statement", "foreach_statement", "while_statement", "do_statement"} and anc.id == getattr(
                    p.child_by_field_name("body"), "id", -1):
                return anc, None
            anc = p
        return None

    def _default_after_check(self, br, name: str) -> bool:
        """`if (!Allowed.Contains(x)) { x = "default"; }`: the check passed on the other path, so x is clean either way."""
        branch, owner = br
        if owner is None:
            return False
        cond = owner.child_by_field_name("condition")
        if cond is None:
            return False
        in_then = owner.child_by_field_name("consequence") is not None and owner.child_by_field_name("consequence").id == branch.id
        got = self._check_names(cond, not in_then, set())
        for k, (need, kinds) in got.items():
            if k == name and not need and (set(kinds) & CLEARS.get(self.sink_kind, GENERAL_ONLY) or (
                    {"slash", "nodouble"} <= set(kinds) and "url" in CLEARS.get(self.sink_kind, set()))):
                return True
        return False

    def _members_note(self, method, i: int) -> str:
        mem = self._ret_members.get((method.id, self.sink_kind, i))
        return f" {MEMBERS_MARK}{','.join(mem)})" if mem else ""

    def returns_source(self, method, mode: str = "any") -> str | None:
        """Origin if this same-file method returns request data (a getter such as `private string GetInput()`)."""
        key = (method.id, mode, self.sink_kind)
        if key in self._src_summaries:
            return self._src_summaries[key]
        if key in self._src_busy:
            return None
        self._src_busy.add(key)
        out = None
        body = method.child_by_field_name("body") or next(
            (c for c in method.children if c.type == "arrow_expression_clause"), None)
        if body is not None:
            taint = self.tainted(method, mode, own=True)  # what the helper yields on its own; call arguments are judged at the call
            rets = [body] if body.type == "arrow_expression_clause" else [
                r for r in iter_nodes(body, FUNCTION_LIKE) if r.type == "return_statement"]
            for r in rets:
                vals = [c for c in r.children if c.is_named]
                if not vals:
                    continue
                out = self.leading_taint(vals[-1], taint) if mode == "leading" else self.expr_taint(vals[-1], taint)
                if out and vals[-1].type == "identifier":
                    nm = node_text(vals[-1], self.src)
                    members = sorted({k[len(nm) + 1:].split(".")[0] for k in taint if k.startswith(nm + ".")})
                    if nm not in taint and members and MEMBERS_MARK not in out:
                        out = f"{out} {MEMBERS_MARK}{','.join(members)})"  # only these members of the returned object carry it
                if out:
                    break
        self._src_busy.discard(key)
        self._src_summaries[key] = out
        return out

    def leading_taint(self, expr, taint: dict[str, str]) -> str | None:
        """Origin if tainted data controls the beginning of expr's string value (e.g. a URL's scheme/host). Operators
        that put text in front of a value (concatenation, interpolation, Format, Concat, Join) are judged here; every
        other shape (properties, tuples, collections, lambdas, helper calls, awaits, switch arms) is the ordinary
        carrier logic of expr_taint run with the leading reading switched on."""
        got = self._leading_core(expr, taint)
        if got is not _NH:
            return got
        saved, self._lead = self._lead, True
        try:
            return self.expr_taint(expr, taint)
        finally:
            self._lead = saved

    def _leading_core(self, expr, taint: dict[str, str]):
        t = expr.type
        if t == "parenthesized_expression" or t == "cast_expression":
            inner = [c for c in expr.children if c.is_named]
            return self.leading_taint(inner[-1], taint) if inner else None
        if t == "interpolated_string_expression":
            prefix = ""
            for c in expr.children:
                if c.type == "interpolation":
                    if prefix == "" or SCHEME_ONLY_RE.match(prefix):  # `$"https://{host}/x"`: the host is the value
                        return self.expr_taint(_interp_expr(c), taint)
                    return None
                if c.type in {"string_content", "interpolated_verbatim_string_text", "interpolated_raw_string_text",
                              "string_literal_content"} and node_text(c, self.src).strip():
                    prefix += node_text(c, self.src).strip()
            return None
        if t == "binary_expression":
            op = expr.child_by_field_name("operator")
            if op is not None and node_text(op, self.src) == "??":
                for side in (expr.child_by_field_name("left"), expr.child_by_field_name("right")):
                    hit = self.leading_taint(side, taint) if side is not None else None
                    if hit:
                        return hit
                return None
            if op is not None and node_text(op, self.src) == "+":
                left = expr.child_by_field_name("left")
                if left is not None and left.type in STRING_NODES and SCHEME_ONLY_RE.match(
                        node_text(left, self.src).strip('@$"').strip()):
                    right = expr.child_by_field_name("right")  # "https://" + host: the host is the value
                    return self.leading_taint(right, taint) if right is not None else None
                return self.leading_taint(left, taint) if left is not None else None
            return None
        if t == "conditional_expression":
            for b in (expr.child_by_field_name("consequence"), expr.child_by_field_name("alternative")):
                hit = self.leading_taint(b, taint) if b is not None else None
                if hit:
                    return hit
            return None
        if t == "object_creation_expression":
            ctype = expr.child_by_field_name("type")
            if ctype is not None and node_text(ctype, self.src).split(".")[-1] in {"Uri", "UriBuilder"}:
                args = call_arguments(expr)
                return self.leading_taint(args[0], taint) if len(args) == 1 else None
            return _NH
        if t == "invocation_expression":
            _, name = invocation_name(expr, self.src)
            fn = expr.child_by_field_name("function")
            if name in STRING_PASSTHROUGH and fn is not None and fn.type in {"member_access_expression", "conditional_access_expression"}:
                recv = fn.child_by_field_name("expression" if fn.type == "member_access_expression" else "condition")
                return self.leading_taint(recv, taint) if recv is not None else None
            if name == "Format" and fn is not None and node_text(fn, self.src).replace(" ", "") in {
                    "string.Format", "String.Format", "System.String.Format"}:
                fargs = call_arguments(expr)
                lead = re.match(r'@?"\s*\{(\d+)', node_text(fargs[0], self.src)) if fargs else None
                if lead and int(lead.group(1)) + 1 < len(fargs):  # string.Format("{0}.asp?x", url): url leads
                    return self.leading_taint(fargs[int(lead.group(1)) + 1], taint)
                return None
            if name in {"Concat", "Join"} and fn is not None and node_text(fn, self.src).replace(" ", "").split(".")[0] in {
                    "string", "String", "System"}:
                cargs = call_arguments(expr)[1:] if name == "Join" else call_arguments(expr)
                for a in cargs:
                    if a.type in STRING_NODES and a.type != "interpolated_string_expression":
                        lit = node_text(a, self.src).strip('@$"').strip()
                        if not lit or SCHEME_ONLY_RE.match(lit):
                            continue  # an empty or scheme-only piece: what follows is the host
                        return None
                    return self.leading_taint(a, taint)
                return None
            if name in {"Get", "GetValues"} and fn is not None and fn.type == "member_access_expression":
                recv = fn.child_by_field_name("expression")  # Request.Params.Get("x"), Request.Form.Get("x")
                if recv is not None and REQUEST_SOURCE_RE.search(node_text(recv, self.src)):
                    return self.expr_taint(expr, taint)
            args = call_arguments(expr)
            if name in CLASS_SANITIZERS and self._framework_call(expr):
                if self.sink_kind in CLASS_SANITIZERS[name]:
                    return None
                return self.leading_taint(args[0], taint) if args else None
            for m in self._local_callees(expr):
                for i in self.returns_param(m):
                    if i < len(args):
                        hit = self.leading_taint(args[i], taint)
                        if hit:
                            return f"{hit} -> returned by {name}()" + self._members_note(m, i)
                src = self.returns_source(m, "leading")
                if src:
                    return f"{src} -> returned by {name}()"
            return _NH
        if t in {"parenthesized_expression", "cast_expression", "interpolated_string_expression", "binary_expression",
                 "conditional_expression"}:
            return None
        return _NH

    def is_data_type(self, tname: str) -> bool:
        """A DTO declared in this file: a record, or a class with properties and no parameterised constructor
        (a class with constructor dependencies is a service, not request data)."""
        for c in self.classes_by_name.get(tname, []):
            if c.type == "interface_declaration":
                continue
            if c.type in {"record_declaration", "record_struct_declaration"}:
                return True
            if self._params(c) or any(self._params(k) for k in self.ctors.get(c.id, [])):
                continue
            if any(n.type == "property_declaration" for n in c.children[-1].children if c.children):
                return True
        return False

    def _is_input_type(self, type_txt: str) -> bool:
        """Parameter type whose value is bound from the request body / form / query (not a service)."""
        core = type_core(type_txt)
        if not core or SAFE_TYPE_RE.match(core) or core in self.enum_names or core in FRAMEWORK_PARAM_TYPES:
            return False
        if core in BODY_TYPES:
            return True
        cm = COLLECTION_TYPE_RE.match(re.sub(r"\s+", "", type_txt))
        if cm:
            inner = cm.group(1).split(",")[-1]
            return self._is_input_type(inner) or bool(TEXT_TYPE_RE.match(inner))
        if type_txt.strip().endswith("[]"):
            elem = type_txt.strip()[:-2]
            return self._is_input_type(elem) and type_core(elem) not in {"byte", "char"}
        if core in self.classes_by_name:
            return self.is_data_type(core)
        if re.match(r"^I[A-Z]", core) or core in {"string", "object", "dynamic", "var", "void"}:
            return False
        return bool(DTO_SUFFIX_RE.search(core)) and core not in REQUEST_TYPES

    def _endpoint_kind(self, scope) -> str | None:
        """'action' for request-handling methods / lambdas, 'grpc' for gRPC handlers, None otherwise."""
        if scope.type == "lambda_expression":
            return "action" if self._is_map_lambda(scope) else None
        if scope.type != "method_declaration":
            return None
        attrs = extract_attribute_names(scope, self.src)
        if attrs & HTTP_ATTR_NAMES or attrs & {"FunctionName", "FunctionNameAttribute"}:
            return "action"
        if self._registered_as_handler(scope):
            return "action"  # `app.MapPut("/x", UpdateAccount)`: a method group registered as a minimal-API handler
        cls = self.class_of(scope)
        if cls is None or "NonAction" in attrs:
            return None
        mods = {node_text(c, self.src) for c in scope.children if c.type == "modifier"}
        if "public" not in mods or "static" in mods:
            return None
        bases = [type_core(node_text(b, self.src)) for bl in cls.children if bl.type == "base_list" for b in bl.children if b.is_named]
        cname = node_text(cls.child_by_field_name("name"), self.src) if cls.child_by_field_name("name") is not None else ""
        mname = node_text(scope.child_by_field_name("name"), self.src) if scope.child_by_field_name("name") is not None else ""
        ret = scope.child_by_field_name("returns")
        rtxt = node_text(ret, self.src) if ret is not None else ""
        if set(bases) & {"Hub", "DynamicHub"}:
            return "action" if mname not in {"OnConnectedAsync", "OnDisconnectedAsync", "Dispose"} else None
        if "public" in mods and self._is_operation(scope, cls, bases, mname):
            return "action"
        if "Service" in bases and re.match(r"(?:Get|Post|Put|Delete|Patch|Head|Options|Any)(?:Async)?$", mname):
            return "action"  # ServiceStack: a Service subclass routes request DTOs to verb-named methods
        if "PageModel" in bases:
            return "action" if re.match(r"On(?:Get|Post|Put|Delete|Patch)", mname) else None
        if "ApiController" in bases and re.match(r"(?:Get|Post|Put|Delete|Patch|Head|Options)", mname):
            return "action"  # Web API 2 routes by verb prefix
        if (set(bases) & {"Controller", "ControllerBase", "ApiController"} or cname.endswith("Controller")) and (
                "Result" in rtxt or "HttpResponseMessage" in rtxt or rtxt.startswith(("Task", "ValueTask"))):
            return "action"
        plist = scope.child_by_field_name("parameters")
        if plist is not None and "ServerCallContext" in node_text(plist, self.src) and "override" in mods:
            return "grpc"
        return None

    def _is_operation(self, method, cls, bases: list, mname: str) -> bool:
        """A remotely callable operation: it carries an operation attribute itself, or implements an interface method of
        this file that does (WCF `[ServiceContract] interface I { [OperationContract] ... }`)."""
        if extract_attribute_names(method, self.src) & OPERATION_ATTRS:
            return True
        ops = self.__dict__.get("_iface_ops")
        if ops is None:  # one walk of the file, not one per public method
            ops = self.__dict__["_iface_ops"] = {}
            for n in iter_nodes(self.root):
                if n.type == "interface_declaration":
                    iname = node_text(n.child_by_field_name("name"), self.src)
                    for m in iter_nodes(n):
                        if m.type == "method_declaration" and extract_attribute_names(m, self.src) & OPERATION_ATTRS:
                            ops.setdefault(iname, set()).add(node_text(m.child_by_field_name("name"), self.src))
        return any(mname in ops.get(b, ()) for b in bases)

    def _message_handler(self, lam) -> bool:
        """The lambda is attached to a message event of a queue / bus client (`consumer.Received += ...`,
        `processor.ProcessMessageAsync += ...`, `client.OnMessage(...)`), judged by the declared type of the client."""
        par = lam.parent
        recv = None
        if par is not None and par.type == "assignment_expression":
            left = par.child_by_field_name("left")
            if left is not None and left.type == "member_access_expression" and node_text(
                    left.child_by_field_name("name"), self.src) in MESSAGE_EVENTS:
                recv = left.child_by_field_name("expression")
        elif par is not None and par.type == "argument":
            inv = par.parent.parent if par.parent is not None else None
            if inv is not None and inv.type == "invocation_expression":
                fn = inv.child_by_field_name("function")
                if fn is not None and fn.type == "member_access_expression" and node_text(
                        fn.child_by_field_name("name"), self.src) in MESSAGE_EVENTS:
                    recv = fn.child_by_field_name("expression")
        if recv is None:
            return False
        tn = self.expr_type(recv, lam)
        return bool(tn) and type_core(tn) in MESSAGE_CLIENTS

    def _seed_params(self, scope, call_site: bool = True) -> dict[str, str]:
        params = scope.child_by_field_name("parameters")
        if params is None:
            params = next((c for c in scope.children if c.type == "parameter_list"), None)
        if params is None:
            return {}
        kind = self._endpoint_kind(scope)
        is_endpoint = kind is not None
        out = {}
        first_grpc = True
        for p in params.children:
            if p.type != "parameter":
                continue
            name = p.child_by_field_name("name")
            ptype = p.child_by_field_name("type")
            if name is None:
                continue
            attrs = extract_attribute_names(p, self.src)
            type_txt = node_text(ptype, self.src).replace(" ", "") if ptype is not None else ""
            text_type = bool(TEXT_TYPE_RE.match(type_txt))
            pname = node_text(name, self.src)
            core = type_core(type_txt)
            if attrs & {"FromServices", "FromServicesAttribute", "FromKeyedServices", "FromKeyedServicesAttribute"}:
                continue
            if attrs & FROM_ATTR_NAMES and (text_type or "FromBody" in attrs or "FromBodyAttribute" in attrs):
                out[pname] = f"request parameter '{pname}' ([{sorted(attrs & FROM_ATTR_NAMES)[0]}])"
            elif is_endpoint and text_type:
                out[pname] = f"endpoint parameter '{pname}'"
            elif attrs & {"AsParameters", "AsParametersAttribute", "FromForm", "FromQuery", "FromHeader", "FromRoute"} and not (
                    SAFE_TYPE_RE.match(core) or core in self.enum_names):
                out[pname] = f"request parameter '{pname}' (bound from the request)"
            elif is_endpoint and kind == "grpc":
                if first_grpc and core not in FRAMEWORK_PARAM_TYPES and not re.match(r"^I(?:Async|Server)", core):
                    out[pname] = f"gRPC request message '{pname}'"
                first_grpc = False
            elif is_endpoint and self._is_input_type(type_txt):
                out[pname] = f"request model parameter '{pname}' (bound from the request)"
            elif core in MESSAGE_TYPES or any(a.endswith("Trigger") for a in attrs) and not SAFE_TYPE_RE.match(core) and (
                    core not in REQUEST_TYPES):
                out[pname] = f"received message '{pname}'"
        if scope.type in {"lambda_expression", "anonymous_method_expression"} and self._message_handler(scope):
            names = [node_text(c if c.type == "identifier" else c.child_by_field_name("name"), self.src)
                     for c in params.children if c.type == "identifier" or (c.type == "parameter" and c.child_by_field_name("name") is not None)]
            if params.type in {"implicit_parameter", "identifier"}:  # `async args => ...`
                names = [node_text(params, self.src)]
            if names:
                out.setdefault(names[-1], f"received message '{names[-1]}'")
        for i, prm in enumerate(self._params(scope)) if scope.type in {"method_declaration", "local_function_statement", "constructor_declaration"} else []:
            pn = prm.child_by_field_name("name")
            if call_site and pn is not None and (scope.id, i) in self.call_seeds:
                out.setdefault(node_text(pn, self.src), self.call_seeds[(scope.id, i)])
        if self.xf is not None and call_site and scope.type == "method_declaration":  # message types handed over a queue (see xfile)
            for k, v in self.xf.typed_seeds(self, scope).items():
                out.setdefault(k, v)
        return out

    def _regex_strip(self, inv) -> bool:
        """`Regex.Replace(x, @"[^a-zA-Z0-9_-]", "")`: a negated class of safe characters replaced by nothing (or by
        another safe character) leaves only safe characters."""
        if invocation_name(inv, self.src)[1] != "Replace" or self._local_callees(inv):
            return False
        args = call_arguments(inv)
        recv = invocation_name(inv, self.src)[0]
        if recv.split(".")[-1] != "Regex" or len(args) < 3:
            return False
        pat, rep = args[1], args[2]
        if pat.type not in STRING_NODES or rep.type not in STRING_NODES or "{" in node_text(pat, self.src).replace("{0", ""):
            return False
        p = node_text(pat, self.src).lstrip("@$").strip('"')
        r = node_text(rep, self.src).lstrip("@$").strip('"')
        m = re.fullmatch(r"\[\^([A-Za-z0-9_ \wds@-]+)\]\+?", p)
        return bool(m) and re.fullmatch(r"[A-Za-z0-9_-]*", r) is not None

    def _framework_call(self, inv) -> bool:
        """The call is a known framework encoder / path API (`HttpUtility.HtmlEncode`, `Path.GetFileName`,
        `HtmlEncoder.Default.Encode`). A same-file or other-file helper with the same name is judged by its name like any
        helper (SANITIZER_NAME_RE), not by this table."""
        if self._local_callees(inv):
            return False
        recv = invocation_name(inv, self.src)[0]
        if not recv or any(seg in FRAMEWORK_ENCODER_TYPES for seg in recv.replace(" ", "").split(".")):
            return True
        fn = inv.child_by_field_name("function")
        target = fn.child_by_field_name("expression") if fn is not None and fn.type == "member_access_expression" else None
        if target is not None and target.type == "identifier":
            # `var enc = HtmlEncoder.Default;` / an injected `HtmlEncoder _encoder`: the receiver is a framework encoder
            if any(re.search(r"\b(?:HtmlEncoder|UrlEncoder|JavaScriptEncoder|TextEncoder)\b", node_text(v, self.src))
                   for v in resolve_values(target, self.src)):
                return True
            tp = self.expr_type(target, inv)
            return bool(tp) and type_core(tp) in {"HtmlEncoder", "UrlEncoder", "JavaScriptEncoder", "TextEncoder"}
        return False

    def _is_principal(self, inv) -> bool:
        """`User.FindFirst(..)` / `principal.FindFirstValue(..)`: the receiver is the request's ClaimsPrincipal."""
        fn = inv.child_by_field_name("function")
        recv = fn.child_by_field_name("expression") if fn is not None and fn.type == "member_access_expression" else None
        if recv is None:
            return False
        txt = node_text(recv, self.src).replace(" ", "")
        if re.search(r"(?:^|\.)(?:User|ClaimsPrincipal|Principal|CurrentUser)$", txt):
            return True
        return (self.expr_type(recv, inv) or "") in {"ClaimsPrincipal", "IPrincipal", "ClaimsIdentity"}

    def _getters(self, cls, name: str) -> list:
        """Getter bodies of the property `name` declared by `cls` or a base class of this file (auto-properties: none)."""
        out = []
        for c in self._class_chain(cls):
            for dl in c.children:
                if dl.type != "declaration_list":
                    continue
                for p in dl.children:
                    pn = p.child_by_field_name("name") if p.type == "property_declaration" else None
                    if pn is None or node_text(pn, self.src) != name:
                        continue
                    if any(x.type == "arrow_expression_clause" for x in p.children):
                        out.append(p)
                    for al in p.children:
                        if al.type == "accessor_list":
                            out += [a for a in al.children if a.type == "accessor_declaration"
                                    and node_text(a, self.src).lstrip().startswith("get")
                                    and (a.child_by_field_name("body") is not None
                                         or any(x.type == "arrow_expression_clause" for x in a.children))]
        return out

    def _getter_taint(self, expr, name: str) -> str | None:
        """`Schema` read inside a class that declares `string Schema => <request data>` (or a `get { return ...; }`
        accessor): the origin its getter returns. Auto-properties and locals / parameters of the same name are not this."""
        cls = self.class_of(expr)
        if cls is None or self._is_local(name, expr):
            return None
        return next((got for g in self._getters(cls, name) if (got := self.returns_source(g))), None)

    def _member_getter_taint(self, expr, recv, name: str) -> str | None:
        """`builder.Sql` where a same-file class declares `Sql` with a getter body (`=> _sb.ToString()`): what the getter
        returns, judged with the request data its class fields hold. The receiver's type is used when known; otherwise
        every same-file class that declares such a getter counts (over-approximation)."""
        tn = self.expr_type(recv, expr)
        classes = self.classes_for_type(tn) if tn else []
        if not classes:
            classes = [c for cs in self.classes_by_name.values() for c in cs]
        for cls in classes:
            for g in self._getters(cls, name):
                got = self.returns_source(g)
                if got:
                    return got
        return None

    def _typed_member_seed(self, expr, recv, name) -> str | None:
        """`job.Tool` where `job` is typed as an in-file class whose `Tool` member receives request data somewhere."""
        if not self._fs_by_class or recv is None or name is None:
            return None
        root = recv
        while root is not None and root.type == "member_access_expression":
            root = root.child_by_field_name("expression")
        if root is None or (root.type == "identifier" and self._is_local(node_text(root, self.src), expr)):
            return None  # a local / parameter object is judged by what happens to it in this method
        tn = self.expr_type(recv, expr)
        if not tn:
            return None
        member = node_text(name, self.src)
        for c in self.classes_for_type(tn):
            for cc in self._class_chain(c):
                o = self._fs_by_class.get(cc.id, {}).get(member)
                if o:
                    return o
        return None

    def _delegate_lambdas(self, ident) -> list:
        """Lambdas a local delegate variable can hold: assigned directly, or returned by a same-file factory method."""
        out = []
        for v in resolve_values(ident, self.src):
            if v is ident:
                continue
            if v.type in {"lambda_expression", "anonymous_method_expression"}:
                out.append(v)
            elif v.type == "invocation_expression":
                for m in self._local_callees(v):
                    body = m.child_by_field_name("body") or next((c for c in m.children if c.type == "arrow_expression_clause"), None)
                    if body is None:
                        continue
                    cands = [c for c in body.children if c.is_named] if body.type == "arrow_expression_clause" else [
                        next((c for c in r.children if c.is_named), None) for r in iter_nodes(body, FUNCTION_LIKE)
                        if r.type == "return_statement"]
                    out.extend(c for c in cands if c is not None and c.type in {"lambda_expression", "anonymous_method_expression"})
        return out

    def _lambda_result(self, lam, taint: dict, recv_origin: str | None) -> str | None:
        """Origin of what a projection lambda (`xs.Select(x => ...)`) returns, its parameters taking the taint of the
        receiver. Evaluated on a copy, so a clean projection (encoder, GetFileName, parse) ends the flow."""
        plist = lam.child_by_field_name("parameters")
        names = []
        if plist is not None and plist.type in {"implicit_parameter", "identifier"}:
            names = [node_text(plist, self.src)]
        elif plist is not None:
            names = [node_text(p.child_by_field_name("name"), self.src) for p in plist.children
                     if p.type == "parameter" and p.child_by_field_name("name") is not None]
            names += [node_text(p, self.src) for p in plist.children if p.type == "identifier"]
        lt = dict(taint)
        for nm in names:
            if recv_origin:
                lt[nm] = recv_origin
            else:
                lt.pop(nm, None)
        body = lam.child_by_field_name("body")
        if body is None:
            return None
        if body.type != "block":
            return self.expr_taint(body, lt)
        self._propagate(body, lt, "any")
        for r in iter_nodes(body, FUNCTION_LIKE):
            if r.type == "return_statement":
                vals = [c for c in r.children if c.is_named]
                if vals:
                    hit = self.expr_taint(vals[-1], lt)
                    if hit:
                        return hit
        return None

    def _callback_params(self, lam, taint: dict, mode: str) -> dict[str, str]:
        """Parameters of a lambda passed to a LINQ / collection / task-continuation call take the taint of the
        receiver (`items.Select(x => ...)`, `list.ForEach(x => ...)`, `task.ContinueWith(t => ...)`)."""
        arg = lam.parent
        if arg is None or arg.type != "argument":
            return {}
        inv = arg.parent.parent if arg.parent is not None else None
        if inv is None or inv.type != "invocation_expression":
            return {}
        parts = self._call_parts(inv)
        if parts is None or parts[1] is None or parts[0] not in CALLBACK_METHODS:
            return {}
        origin = self.expr_taint(parts[1], taint)
        if not origin:
            return {}
        plist = lam.child_by_field_name("parameters")
        names = []
        if plist is not None and plist.type in {"implicit_parameter", "identifier"}:
            names = [node_text(plist, self.src)]
        elif plist is not None:
            names = [node_text(p.child_by_field_name("name"), self.src) for p in plist.children
                     if p.type == "parameter" and p.child_by_field_name("name") is not None]
            names += [node_text(p, self.src) for p in plist.children if p.type == "identifier"]
        return {n: origin for n in names}

    def _delegate_params(self, lam, taint: dict, mode: str) -> dict[str, str]:
        """`Action<string> run = v => Use(v); run(q);` / `run.Invoke(q)`: a lambda stored in a local takes the taint of
        the arguments its call sites pass."""
        p = lam.parent
        if p is not None and p.type == "equals_value_clause":
            p = p.parent
        if p is None or p.type != "variable_declarator":
            return {}
        nm = p.child_by_field_name("name") or next((c for c in p.children if c.type == "identifier"), None)
        host = enclosing(p, FUNCTION_LIKE)
        if nm is None or host is None:
            return {}
        name = node_text(nm, self.src)
        plist = lam.child_by_field_name("parameters")
        if plist is not None and plist.type in {"implicit_parameter", "identifier"}:
            names = [node_text(plist, self.src)]
        elif plist is not None:
            names = [node_text(x.child_by_field_name("name"), self.src) for x in plist.children
                     if x.type == "parameter" and x.child_by_field_name("name") is not None]
            names += [node_text(x, self.src) for x in plist.children if x.type == "identifier"]
        else:
            return {}
        out: dict[str, str] = {}
        ev = self.leading_taint if mode == "leading" else self.expr_taint
        for inv in iter_nodes(host):
            if inv.type != "invocation_expression" or inv.start_byte < lam.end_byte - 0 and inv.start_byte >= lam.start_byte:
                continue
            fn = inv.child_by_field_name("function")
            callee = None
            if fn is not None and fn.type == "identifier":
                callee = node_text(fn, self.src)
            elif fn is not None and fn.type == "member_access_expression" and node_text(fn.child_by_field_name("name"), self.src) == "Invoke":
                callee = node_text(fn.child_by_field_name("expression"), self.src)
            if callee != name:
                continue
            for i, a in enumerate(call_arguments(inv)):
                if i < len(names) and names[i] not in out:
                    o = ev(a, taint)
                    if o:
                        out[names[i]] = o
        return out

    def _binds_request(self, inv) -> bool:
        """`this.Bind<T>()` inside a Nancy module, or `request.Bind<T>()` on a typed HttpRequest (Carter)."""
        fn = inv.child_by_field_name("function")
        recv = fn.child_by_field_name("expression") if fn is not None and fn.type == "member_access_expression" else None
        if recv is None or recv.type == "this_expression" or node_text(recv, self.src) == "this":
            cls = self.class_of(inv)
            return cls is not None and any(
                type_core(node_text(b, self.src)) in {"NancyModule", "NancyModuleBase"}
                for c in self._class_chain(cls) for bl in c.children if bl.type == "base_list" for b in bl.children if b.is_named)
        tn = self.expr_type(recv, inv)
        return bool(tn) and type_core(tn) in {"HttpRequest", "HttpRequestBase", "HttpRequestData"}

    def _registered_as_handler(self, method) -> bool:
        names = self.__dict__.get("_handler_names")
        if names is None:
            names = self._handler_names = set()
            for n in iter_nodes(self.root):
                if n.type == "invocation_expression" and invocation_name(n, self.src)[1] in MAP_METHODS:
                    for a in call_arguments(n):
                        inner = next((c for c in a.children if c.is_named), a) if a.type == "argument" else a
                        if inner is not None and inner.type in {"identifier", "member_access_expression"}:
                            names.add(node_text(inner, self.src).split(".")[-1])
        nm = method.child_by_field_name("name")
        return nm is not None and node_text(nm, self.src) in names

    def _is_map_lambda(self, lam) -> bool:
        arg = lam.parent
        if arg is None or arg.type != "argument":
            return False
        inv = enclosing(arg, {"invocation_expression"})
        if inv is None:
            return False
        _, name = invocation_name(inv, self.src)
        return name in MAP_METHODS

    # ---------------------------------------------------------------- validated values (structure only)
    # A "validation entry" maps the text of a checked value to (needs_canonical, kinds). Kinds say which sink class
    # the check protects (see CLEARS). `needs_canonical` marks a prefix check on a value that is only safe when the
    # caller already canonicalised it (Path.GetFullPath); it is resolved at the call site of a helper.
    @staticmethod
    def _put(out: dict, key: str, need: bool, kinds) -> None:
        kinds = frozenset(kinds)
        if key in out:
            n0, k0 = out[key]
            out[key] = (n0 and need, k0 | kinds)
        else:
            out[key] = (need, kinds)

    @classmethod
    def _conj(cls, a: dict, b: dict) -> dict:
        out = dict(a)
        for k, (n, ks) in b.items():
            cls._put(out, k, n, ks)
        return out

    @staticmethod
    def _disj(a: dict, b: dict) -> dict:
        out = {}
        for k in a.keys() & b.keys():
            out[k] = (a[k][0] or b[k][0], a[k][1] & b[k][1])
        return {k: v for k, v in out.items() if v[1]}

    def _norm(self, node) -> str:
        return re.sub(r"!(?!=)", "", node_text(node, self.src).replace(" ", "").replace("?", "")).removeprefix("this.")

    def _mark(self, out: dict, node, kinds, need: bool = False) -> None:
        """Record that `node` (a checked value) is validated; a host part also validates the object it belongs to
        for the host kind only. `need` (a prefix check that only protects an already canonical path) is recorded as the
        kind "pathneed", which clears nothing until a call site shows the value is canonical."""
        if node is None:
            return
        if need and "path" in kinds:
            kinds = (set(kinds) - {"path"}) | {"pathneed"}
            need = False
        t = node.type
        if t == "parenthesized_expression":
            inner = [c for c in node.children if c.is_named]
            return self._mark(out, inner[0], kinds, need) if inner else None
        if t == "argument":
            inner = [c for c in node.children if c.is_named]
            return self._mark(out, inner[-1], kinds, need) if inner else None
        if t in {"suppress_nullable_warning_expression", "postfix_unary_expression"} and node_text(node, self.src).rstrip().endswith("!"):
            inner = [c for c in node.children if c.is_named]  # `model.Url!`: the null-forgiving operator changes nothing about the value
            return self._mark(out, inner[0], kinds, need) if inner else None
        if t == "declaration_expression":  # `out var col`
            ids = [c for c in node.children if c.type == "identifier"]
            return self._mark(out, ids[-1], kinds, need) if ids else None
        if t == "invocation_expression" and invocation_name(node, self.src)[1] == "GetFullPath":
            for a in call_arguments(node):
                self._mark(out, a, kinds, need)
            return
        if t in {"identifier", "member_access_expression"}:
            self._put(out, self._norm(node), need, kinds)
            if t == "member_access_expression":
                nm = node.child_by_field_name("name")
                root = node
                while root.type == "member_access_expression" and root.child_by_field_name("expression") is not None:
                    root = root.child_by_field_name("expression")
                if nm is not None and node_text(nm, self.src) in HOST_PARTS and root.type == "identifier":
                    self._put(out, node_text(root, self.src), need, {"host"})
                    for srcx in self._uri_sources(root):  # `Uri.TryCreate(q, .., out u)` / `new Uri(q)`: the text it was built from
                        self._put(out, self._norm(srcx), need, {"host"})
                        self._since(self._norm(srcx), srcx.end_byte)

    def _since(self, key: str, pos: int) -> None:
        """The proof for `key` was established at `pos`, earlier than the `if` that uses it: writes to `key` after `pos`
        cancel it."""
        d = self.__dict__.setdefault("_derived_start", {})
        d[key] = min(pos, d.get(key, pos))

    def _uri_sources(self, ident) -> list:
        """Expressions a Uri variable was parsed from: `new Uri(x)`, `Uri.TryCreate(x, .., out var u)`, `u = new Uri(x)`."""
        name = node_text(ident, self.src)
        scope = self.scope_of(ident)
        found = []
        for n in iter_nodes(scope) if scope is not None else ():
            if n.type == "invocation_expression" and invocation_name(n, self.src)[1] == "TryCreate":
                args = call_arguments(n)
                if args and any(re.match(r"\s*(?:out\s+)?(?:var\s+|Uri\s+)?" + re.escape(name) + r"\s*$", node_text(a, self.src)) for a in args):
                    found.append(args[0])
            elif n.type == "object_creation_expression" and node_text(n.child_by_field_name("type"), self.src).split(".")[-1] in {"Uri", "UriBuilder"}:
                par = n.parent
                if par is not None and par.type == "equals_value_clause":
                    par = par.parent
                tgt = par.child_by_field_name("name") if par is not None and par.type == "variable_declarator" else (
                    par.child_by_field_name("left") if par is not None and par.type == "assignment_expression" else None)
                args = call_arguments(n)
                if tgt is not None and node_text(tgt, self.src) == name and args:
                    found.append(args[0])
        return found

    # ---- structural facts used to accept a check
    def _field_decls(self, name: str) -> list:
        idx = self.__dict__.get("_fdecl_index")
        if idx is None:
            idx = self._fdecl_index = {}
            for n in iter_nodes(self.root):
                if n.type == "field_declaration":
                    mods = {node_text(c, self.src) for c in n.children if c.type == "modifier"}
                    for d in iter_nodes(n):
                        if d.type == "variable_declarator":
                            nm = d.child_by_field_name("name") or next((c for c in d.children if c.type == "identifier"), None)
                            kids = [c for c in d.children if c.is_named and (nm is None or c.id != nm.id)]
                            val = kids[-1] if kids else None
                            if val is not None and val.type == "equals_value_clause":
                                val = next((c for c in val.children if c.is_named), None)
                            if nm is not None:
                                idx.setdefault(node_text(nm, self.src), []).append((mods, val))
        return idx.get(name, [])

    def _literal_collection(self, v) -> bool:
        """A collection built only from literals (`new HashSet<string> { "a", "b" }`, `new[] { "a" }`, `["a", "b"]`)."""
        if v is None:
            return False
        def leaf_ok(e) -> bool:
            if e.type in LITERAL_NODES or e.type in {"boolean_literal", "null_literal", "character_literal", "integer_literal"}:
                return True
            if e.type == "invocation_expression" and invocation_name(e, self.src)[1] == "nameof":
                return True
            if e.type in {"initializer_expression", "collection_expression"}:
                return all(leaf_ok(c) for c in e.children if c.is_named and c.type != "comment")
            if e.type == "expression_element":
                return all(leaf_ok(c) for c in e.children if c.is_named)
            return False
        if v.type in {"object_creation_expression", "implicit_object_creation_expression", "array_creation_expression",
                      "implicit_array_creation_expression"}:
            init = next((c for c in v.children if c.type == "initializer_expression"), None)
            return init is not None and all(
                (leaf_ok(c) if c.type != "initializer_expression" else self._first_literal(c, leaf_ok))
                for c in init.children if c.is_named and c.type != "comment")
        if v.type in {"collection_expression", "initializer_expression"}:
            return leaf_ok(v)
        return False

    def _first_literal(self, init, leaf_ok) -> bool:
        kids = [c for c in init.children if c.is_named and c.type != "comment"]
        return bool(kids) and leaf_ok(kids[0])

    def _trusted_collection(self, recv) -> bool:
        """The receiver of a `Contains`-style check is a readonly / const collection of this file built from literals,
        or a local built from literals that nothing adds to."""
        if recv is None:
            return False
        name = None
        if recv.type == "identifier":
            name = node_text(recv, self.src)
        elif recv.type == "member_access_expression" and recv.child_by_field_name("name") is not None:
            name = node_text(recv.child_by_field_name("name"), self.src)
        if not name:
            return False
        decls = self._field_decls(name)
        if decls and len(decls) > 1 and all(
                ("const" in m or "readonly" in m or not (m & {"public", "protected"})) and self._literal_collection(v)
                for m, v in decls):
            decls = decls[:1]  # the same literal-only field declared in several classes: whichever one is meant is a literal set
        if len(decls) == 1:
            mods, val = decls[0]
            if "const" in mods:
                return self._literal_collection(val)
            # `readonly` only fixes the reference: a field built from literals counts only if nothing in the file writes
            # to it or adds to it, and a non-readonly one must also be out of reach of other classes
            if (("readonly" in mods) or not (mods & {"public", "protected"})) and self._literal_collection(val):
                for n in iter_nodes(self.root):
                    if n.type == "assignment_expression" and self._norm(n.child_by_field_name("left")).removeprefix("this.") == name:
                        return False
                    if n.type == "invocation_expression":
                        fn = n.child_by_field_name("function")
                        if fn is not None and fn.type == "member_access_expression" and self._norm(
                                fn.child_by_field_name("expression")).removeprefix("this.") == name and invocation_name(n, self.src)[1] in {
                                "Add", "AddRange", "Remove", "Clear", "UnionWith", "ExceptWith", "Insert", "TryAdd", "RemoveAll"}:
                            return False
                    if n.type == "argument" and re.match(r"\s*(?:ref|out)\s", node_text(n, self.src)) and name in node_text(n, self.src):
                        return False
                return True
            return False
        if recv.type != "identifier":
            return False
        scope = self.scope_of(recv)
        if scope is None:
            return False
        decl = [d for d in iter_nodes(scope) if d.type == "variable_declarator" and any(
            c.type == "identifier" and node_text(c, self.src) == name for c in d.children)]
        if len(decl) != 1:
            return False
        kids = [c for c in decl[0].children if c.is_named and c.type != "identifier"]
        val = kids[-1] if kids else None
        if val is not None and val.type == "equals_value_clause":
            val = next((c for c in val.children if c.is_named), None)
        if not self._literal_collection(val):
            return False
        for n in iter_nodes(scope):
            if n.type == "invocation_expression":
                fn = n.child_by_field_name("function")
                if fn is not None and fn.type == "member_access_expression" and node_text(
                        fn.child_by_field_name("expression"), self.src) == name and invocation_name(n, self.src)[1] in {
                        "Add", "AddRange", "Remove", "Clear", "UnionWith", "ExceptWith", "Insert", "TryAdd"}:
                    return False
            elif n.type == "assignment_expression" and node_text(n.child_by_field_name("left"), self.src) == name:
                return False
        return True

    def _canonical_expr(self, expr) -> bool:
        """The value is a canonical path (`Path.GetFullPath(..)`, `FileInfo.FullName`), directly or through locals."""
        vals = resolve_values(expr, self.src)
        if not vals or any(v is expr for v in vals) and expr.type == "identifier":
            return False
        def canon(v) -> bool:
            for n in iter_nodes(v):
                if n.type == "invocation_expression" and invocation_name(n, self.src)[1] == "GetFullPath":
                    return True
                if n.type == "member_access_expression" and node_text(n.child_by_field_name("name"), self.src) == "FullName":
                    return True
            return False
        return all(canon(v) for v in vals)

    def _trusted_prefix(self, p, depth: int = 7) -> bool:
        """The prefix of a path check is fixed by the code: a literal, a const / static readonly / readonly field,
        a local built from those, or `Path.Combine` / `+` / separator of such parts. Request data is never trusted."""
        if p is None or depth < 0:
            return False
        t = p.type
        if t == "argument":
            inner = [c for c in p.children if c.is_named]
            return self._trusted_prefix(inner[-1], depth) if inner else False
        if t in STRING_NODES and t != "interpolated_string_expression":
            return True
        if t == "interpolated_string_expression":
            return all(self._trusted_prefix(_interp_expr(c), depth - 1) for c in p.children if c.type == "interpolation")
        if t == "parenthesized_expression":
            inner = [c for c in p.children if c.is_named]
            return bool(inner) and self._trusted_prefix(inner[0], depth)
        if t == "binary_expression":
            op = p.child_by_field_name("operator")
            if op is not None and node_text(op, self.src) in {"+", "??"}:
                return all(self._trusted_prefix(x, depth - 1) for x in (p.child_by_field_name("left"), p.child_by_field_name("right")))
            return False
        if t == "conditional_expression":
            return all(self._trusted_prefix(x, depth - 1) for x in (p.child_by_field_name("consequence"), p.child_by_field_name("alternative")))
        if t == "member_access_expression":
            nm = node_text(p.child_by_field_name("name"), self.src)
            if nm in {"DirectorySeparatorChar", "AltDirectorySeparatorChar", "BaseDirectory", "PathSeparator", "Empty"}:
                return True
            decls = self._field_decls(nm)
            return len(decls) == 1 and bool(decls[0][0] & {"const", "readonly"})
        if t == "identifier":
            nm = node_text(p, self.src)
            decls = self._field_decls(nm)
            if len(decls) == 1 and self.scope_of(p) is not None and nm not in self._scope_decls(self.scope_of(p)):
                return bool(decls[0][0] & {"const", "readonly"})
            vals = resolve_values(p, self.src)
            return bool(vals) and not any(v.type == "identifier" and v is p for v in vals) and all(
                self._trusted_prefix(v, depth - 1) for v in vals)
        if t == "invocation_expression":
            name = invocation_name(p, self.src)[1]
            args = call_arguments(p)
            fn = p.child_by_field_name("function")
            if name in {"Combine", "Concat", "GetFullPath", "Join"}:
                return bool(args) and all(self._trusted_prefix(a, depth - 1) for a in args)
            if name in {"ToString", "Trim", "TrimEnd", "TrimStart"} and fn is not None and fn.type == "member_access_expression":
                inner = fn.child_by_field_name("expression")
                if name == "ToString" and inner is not None:
                    ty = self.expr_type(inner, p)
                    if ty and (SAFE_TYPE_RE.match(ty) or ty in self.enum_names):
                        return True  # a number / Guid / enum cannot carry a path segment
                return self._trusted_prefix(inner, depth - 1)
            return name in {"GetCurrentDirectory", "GetFolderPath", "GetTempPath"}
        return False

    SAFE_PATTERN_CLASS = re.compile(r"^(?:\\[dw]|[A-Za-z0-9_\-]|\[(?:\\[dw]|[A-Za-z0-9_\-])+\]|[+*?]|\{\d+(?:,\d*)?\}|[()|]|\?:)+$")

    def _restrictive_pattern(self, pat) -> bool:
        """A literal, fully anchored pattern whose characters are all letters, digits, `_` or `-`: whatever matches is
        safe for any sink. Anything else (dots, slashes, spaces, `.`, `\\S`, an open class) is unknown."""
        if pat is None or pat.type not in STRING_NODES or pat.type == "interpolated_string_expression":
            return False
        txt = node_text(pat, self.src)
        txt = txt[1:] if txt.startswith("@") else txt
        txt = txt.strip('"')
        if txt.startswith('"""'):
            return False
        txt = txt.replace("\\\\", "\\")
        if not txt.startswith("^") or not (txt.endswith("$") or txt.endswith("\\z") or txt.endswith("\\Z")):
            return False
        body = txt[1:-1] if txt.endswith("$") else txt[1:-2]
        if "[^" in body:
            return False
        return bool(self.SAFE_PATTERN_CLASS.match(body)) and bool(body)

    # ---- checks
    @staticmethod
    def _derive(d: dict) -> dict:
        """Hand-written local-URL checks on single characters: a slash not followed by a slash or backslash, or the tilde form."""
        out = {}
        for k, (n, ks) in d.items():
            ks = set(ks)
            if {"dbl_a", "dbl_b"} <= ks:
                ks.add("nodouble")
            if {"tilde", "second_slash"} <= ks:
                ks |= {"slash", "nodouble"}
            out[k] = (n, ks)
        return out

    def _check_names(self, cond, value: bool, seen: set) -> dict:
        """What a condition proves validated when it evaluates to `value`: {text: (needs_canonical, kinds)}."""
        t = cond.type
        if t in {"parenthesized_expression", "await_expression"}:
            inner = [c for c in cond.children if c.is_named]
            return self._check_names(inner[0], value, seen) if inner else {}
        if t == "identifier" and value:
            vals = [v for v in resolve_values(cond, self.src) if v is not cond]
            if len(vals) == 1 and vals[0].type == "invocation_expression" and vals[0].id not in seen:
                got = self._call_validates(vals[0], seen | {vals[0].id})  # `var ok = Url.IsLocalUrl(u); if (!ok) return;`
                for k in got:
                    self._since(k, vals[0].end_byte)
                return got
            return {}
        if t == "prefix_unary_expression" and node_text(cond, self.src).lstrip().startswith("!"):
            inner = [c for c in cond.children if c.is_named]
            return self._check_names(inner[-1], not value, seen) if inner else {}
        if t == "binary_expression":
            op = node_text(cond.child_by_field_name("operator"), self.src) if cond.child_by_field_name("operator") is not None else ""
            l, r = cond.child_by_field_name("left"), cond.child_by_field_name("right")
            if l is None or r is None:
                return {}
            if (op == "&&" and value) or (op == "||" and not value):
                return self._derive(self._conj(self._check_names(l, value, seen), self._check_names(r, value, seen)))
            if op == "||" and value:
                if re.fullmatch(r"\w+\.Length==1", node_text(l, self.src).replace(" ", "")):
                    return self._check_names(r, True, seen)  # a one-character value is the root "/" or a single safe char
                return self._disj(self._check_names(l, True, seen), self._check_names(r, True, seen))
            if op in {"==", "!="} and l.type == "element_access_expression" and r.type == "character_literal":
                subj = l.child_by_field_name("expression")
                idx = [c for c in iter_nodes(l) if c.type == "argument"]
                ch = node_text(r, self.src)[1:-1]
                if subj is not None and len(idx) == 1 and node_text(idx[0], self.src).strip() in {"0", "1"} and subj.type in {
                        "identifier", "member_access_expression"}:
                    i0 = node_text(idx[0], self.src).strip() == "0"
                    equal = (op == "==") == value
                    kinds = None
                    if i0 and equal and ch == "/":
                        kinds = {"slash"}
                    elif i0 and equal and ch == "~":
                        kinds = {"tilde"}
                    elif not i0 and equal and ch == "/":
                        kinds = {"second_slash"}
                    elif not i0 and not equal and ch == "/":
                        kinds = {"dbl_a"}
                    elif not i0 and not equal and ch == "\\\\":
                        kinds = {"dbl_b"}
                    if kinds:
                        out: dict = {}
                        self._mark(out, subj, kinds)
                        return out
                return {}
            rt = node_text(r, self.src).strip()
            if op in {"==", "!=", "Equals"} and r.type in STRING_NODES and r.type != "interpolated_string_expression" and (
                    l.type == "member_access_expression" and node_text(l.child_by_field_name("name"), self.src) in HOST_PARTS):
                if (op == "==") == value:  # the host equals a literal: only that host gets through
                    out: dict = {}
                    self._mark(out, l, {"general"})
                    return out
                return {}
            if op in {"==", "!="} and rt in {"true", "false"}:
                want = (rt == "true") == (op == "==")
                return self._check_names(l, value == want, seen)
            if op in {"==", "!="} and rt == "null" and l.type == "identifier" and (op == "!=") == value:
                return self._lookup_result_proof(l)
            if op in {"==", "!="} and rt == "null" and l.type == "invocation_expression":
                nonnull = (op == "!=") == value
                if nonnull and invocation_name(l, self.src)[1] == "GetCustomAttribute":
                    out: dict = {}
                    fn = l.child_by_field_name("function")
                    if fn is not None and fn.type == "member_access_expression":
                        self._mark(out, fn.child_by_field_name("expression"), {"general"})
                    for a in call_arguments(l)[:1]:
                        self._mark(out, a, {"general"})
                    return out
            return {}
        if t == "invocation_expression":
            return self._call_validates(cond, seen) if value else self._call_rejects(cond)
        if t == "is_pattern_expression":
            # the grammar reads `x is not null && F(x)` as `x is not (null && F(x))`: take the check that follows
            pat = next((c for c in cond.children if c.type in {"negated_pattern", "constant_pattern"}), None)
            negated = pat is not None and pat.type == "negated_pattern"
            subject = cond.children[0] if cond.children else None
            if pat is not None and node_text(pat, self.src).replace(" ", "") in {"notnull", "null"} and subject is not None                     and subject.type == "identifier" and (negated == value):
                return self._lookup_result_proof(subject)  # `ctx is not null` / `ctx is null` (else branch)
            inner = next((c for c in iter_nodes(pat) if c.type == "binary_expression"), None) if pat is not None else None
            if inner is not None and node_text(inner.child_by_field_name("left"), self.src).strip() == "null":
                op = node_text(inner.child_by_field_name("operator"), self.src) if inner.child_by_field_name("operator") is not None else ""
                rest = inner.child_by_field_name("right")
                if rest is not None and ((negated and op == "&&" and value) or (not negated and op == "||" and not value)):
                    return self._check_names(rest, value, seen)
            if inner is not None and not negated and node_text(inner.child_by_field_name("left"), self.src).strip() in {"true", "false"}                     and inner.child_by_field_name("operator") is not None and node_text(inner.child_by_field_name("operator"), self.src) == "&&"                     and value and inner.child_by_field_name("right") is not None:
                return self._check_names(inner.child_by_field_name("right"), True, seen)  # `x is false && Check(y)` parsed as `x is (false && Check(y))`
            return {}
        return {}

    @staticmethod
    def _origin_prefix(lit: str) -> bool:
        """A literal prefix that fixes where a URL points: an absolute origin with its trailing slash
        (`https://app.example/`) or a rooted application path (`/pages/`, `~/pages/`), never a bare `/` or `//`
        (`//host` is protocol-relative)."""
        if re.match(r"^https?://[\w.-]+(?::\d+)?/", lit):
            return True
        return bool(re.match(r"^~?/[\w.-]+/", lit)) and not lit.startswith(("//", "/\\"))

    def _body_callees(self, inv) -> list:
        """Same-file callees whose body can be read (an interface or abstract declaration has none)."""
        return [m for m in self._local_callees(inv) if m.child_by_field_name("body") is not None or any(
            c.type == "arrow_expression_clause" for c in m.children)]

    def _type_has(self, recv, at, part: str) -> bool:
        if recv is None:
            return False
        try:
            t = self.expr_type(recv, at) or ""
        except Exception:
            t = ""
        return part in t

    def _lookup_result_proof(self, ident) -> dict:
        """`var ctx = await interaction.GetAuthorizationContextAsync(url); if (ctx != null)`: an authorisation-server
        lookup that yields null for a return URL no registered client allows validates that URL."""
        out: dict = {}
        for v in resolve_values(ident, self.src):
            while v is not None and v.type in {"await_expression", "parenthesized_expression"}:
                v = next((c for c in v.children if c.is_named), None)
            vfn = v.child_by_field_name("function") if v is not None and v.type == "invocation_expression" else None
            if v is not None and v is not ident and v.type == "invocation_expression" and invocation_name(v, self.src)[1] in {
                    "GetAuthorizationContextAsync", "GetAuthorizationContext"} and not self._body_callees(v) and (
                    vfn is not None and vfn.type == "member_access_expression" and self._type_has(
                        vfn.child_by_field_name("expression"), v, "Interaction")):
                for a in call_arguments(v)[:1]:
                    self._mark(out, a, {"url"})
                    self._since(self._norm(a), v.end_byte)
        return out

    def _call_rejects(self, inv) -> dict:
        """A condition that is FALSE proves something: no `..` segment (`x.Contains("..")`), not an absolute path
        (`Path.IsPathRooted(x)`). Neither alone protects a path sink; together they do (see `_clears`)."""
        name = invocation_name(inv, self.src)[1]
        args = call_arguments(inv)
        fn = inv.child_by_field_name("function")
        out: dict = {}
        if name == "Contains" and args and args[0].type in STRING_NODES and node_text(args[0], self.src).strip('@"') in {"..", "..\\", "../"}:
            if fn is not None and fn.type == "member_access_expression":
                self._mark(out, fn.child_by_field_name("expression"), {"nodots"})
        elif name == "IsPathRooted" and args:
            self._mark(out, args[0], {"norooted"})
        elif name == "StartsWith" and fn is not None and args and node_text(args[0], self.src) in {'"//"', '"/\\\\"'} and                 fn.type == "member_access_expression":
            self._mark(out, fn.child_by_field_name("expression"), {"nodouble"})  # not protocol-relative
        return out

    def _call_validates(self, inv, seen: set) -> dict:
        name = invocation_name(inv, self.src)[1]
        args = call_arguments(inv)
        fn = inv.child_by_field_name("function")
        recv = fn.child_by_field_name("expression") if fn is not None and fn.type == "member_access_expression" else None
        rtxt = node_text(recv, self.src).replace(" ", "") if recv is not None else ""
        out: dict = {}
        if name in {"IsLocalUrl", "IsUrlLocalToHost", "IsValidReturnUrl"} and not self._body_callees(inv) and (
                name != "IsValidReturnUrl" or self._type_has(recv, inv, "Interaction")):
            # framework APIs (IUrlHelper, IIdentityServerInteractionService); a same-file helper with this name is judged by its body
            for a in args[:1]:
                self._mark(out, a, {"url"})
        elif name in {"TryCreate", "IsWellFormedUriString"} and args and any(
                node_text(a, self.src).replace(" ", "").endswith("UriKind.Relative") for a in args[1:]) and not any(
                node_text(a, self.src).replace(" ", "").endswith(("UriKind.Absolute", "UriKind.RelativeOrAbsolute")) for a in args[1:]):
            self._mark(out, args[0], {"url"})  # only a relative reference passes: no scheme or host to choose
        elif name in {"EndsWith", "Equals"} and recv is not None and args and args[0].type in STRING_NODES and (
                args[0].type != "interpolated_string_expression") and recv.type == "member_access_expression" and node_text(
                recv.child_by_field_name("name"), self.src) in HOST_PARTS:
            self._mark(out, recv, {"general"})  # `u.Host.EndsWith(".example.test")` / `u.Host.Equals("api.example.test")
        elif name == "IsMatch" and args:
            pat = None
            if rtxt.split(".")[-1] == "Regex" and len(args) > 1:
                pat = args[1]
            elif recv is not None and recv.type == "identifier":
                decls = self._field_decls(node_text(recv, self.src))
                val = decls[0][1] if len(decls) == 1 else None
                if val is not None and val.type in {"object_creation_expression", "implicit_object_creation_expression"}:
                    cargs = call_arguments(val)
                    pat = cargs[0] if cargs else None
            if pat is not None and self._restrictive_pattern(pat):
                self._mark(out, args[0], {"general"})
        elif name == "StartsWith" and recv is not None and args:
            lit = node_text(args[0], self.src).strip('@"') if args[0].type == "string_literal" else None
            if lit == "/" and recv.type in {"identifier", "member_access_expression"}:
                self._mark(out, recv, {"slash"})  # on its own `//host` still passes; see _call_rejects
            if lit and recv.type in {"identifier", "member_access_expression"} and self._origin_prefix(lit):
                self._mark(out, recv, {"host"} if lit.startswith("http") else {"url"})
            if self._trusted_prefix(args[0]):  # a fixed prefix of a canonical path (checked independently of the URL reading)
                if recv.type == "invocation_expression" and invocation_name(recv, self.src)[1] == "GetFullPath":
                    self._mark(out, recv, {"path"})
                elif recv.type in {"identifier", "member_access_expression"}:
                    self._mark(out, recv, {"path"}, need=not self._canonical_expr(recv))
        elif name in {"Contains", "ContainsKey", "TryGetValue"} and recv is not None and args and self._trusted_collection(recv):
            self._mark(out, args[0], {"general"})
            if name == "TryGetValue" and len(args) >= 2:
                self._mark(out, args[-1], {"general"})  # the value taken out of a literal-built table is one of its literals
        elif name == "TryParse" and args and len(args) >= 2 and (rtxt.split(".")[-1] in SAFE_TYPE_NAMES | {"Enum", "int", "long", "double", "decimal", "bool", "Guid"} or (
                fn is not None and fn.type == "generic_name") or "<" in node_text(inv.child_by_field_name("function"), self.src)):
            self._mark(out, args[0], {"general"})  # a number / Guid / enum name: no quote or keyword can survive
            self._mark(out, args[-1], {"general"})
        elif name == "IsDefined" and args:
            if rtxt.split(".")[-1] == "Enum":
                self._mark(out, args[-1], {"general"})
            elif rtxt.split(".")[-1] == "Attribute":
                self._mark(out, args[0], {"general"})
            elif recv is not None:
                self._mark(out, recv, {"general"})
        elif inv.id not in seen:
            seen = seen | {inv.id}
            for m in self._local_callees(inv):
                for i, (need, kinds) in self._validator_params(m).items():
                    if i < len(args) and args[i].type in {"identifier", "member_access_expression", "argument"}:
                        arg = args[i]
                        kinds = set(kinds)
                        if "pathneed" in kinds:  # the helper's prefix check protects canonical paths only
                            kinds.discard("pathneed")
                            if self._canonical_expr(arg):
                                kinds.add("path")
                        if kinds:
                            self._mark(out, arg, kinds)
            if self.xf is not None:  # a validator declared in another project file
                for binds, vp in self.xf.validators(self, inv):
                    for i, (need, kinds) in vp.items():
                        arg = binds.get(i)
                        if arg is not None and arg.type in {"identifier", "member_access_expression", "argument"}:
                            kinds = set(kinds)
                            if "pathneed" in kinds:
                                kinds.discard("pathneed")
                                if self._canonical_expr(arg):
                                    kinds.add("path")
                            if kinds:
                                self._mark(out, arg, kinds)
        return out

    def _always_exits(self, n) -> bool:
        """The branch cannot fall through: it ends in return / throw / continue / break (all paths of nested ifs)."""
        t = n.type
        if t in {"return_statement", "throw_statement", "continue_statement", "break_statement"}:
            return True
        if t == "expression_statement":
            return any(c.type == "throw_expression" for c in n.children)
        if t == "block":
            kids = [c for c in n.children if c.is_named and c.type != "comment"]
            return bool(kids) and self._always_exits(kids[-1])
        if t == "if_statement":
            cons, alt = n.child_by_field_name("consequence"), n.child_by_field_name("alternative")
            if alt is not None and alt.type == "else_clause":
                alt = next((c for c in alt.children if c.is_named), None)
            return cons is not None and alt is not None and self._always_exits(cons) and self._always_exits(alt)
        return False

    def _failure_exit(self, n, is_bool: bool) -> bool:
        """The branch cannot fall through and ends in a failure: `throw`, or (for a bool helper) `return false` /
        `return null` / `return default`."""
        if not self._always_exits(n):
            return False
        last = n
        while last.type == "block":
            kids = [c for c in last.children if c.is_named and c.type != "comment"]
            last = kids[-1]
        if last.type == "return_statement":
            vals = [c for c in last.children if c.is_named]
            return is_bool and bool(vals) and node_text(vals[-1], self.src).strip() in {"false", "null", "default"}
        return last.type == "throw_statement" or (last.type == "expression_statement" and any(
            c.type == "throw_expression" for c in last.children))

    def _validator_params(self, m) -> dict:
        """Parameters a same-file method actually validates: the check decides the result (`return a.StartsWith(..)`,
        `if (!check(a)) return false;` before `return true`, or an `if (!check(a)) throw`). Returns
        {index: (needs_canonical, kinds)}."""
        cache = self.__dict__.setdefault("_vparams", {})
        if m.id in cache:
            return cache[m.id]
        cache[m.id] = {}
        body = m.child_by_field_name("body") or next((c for c in m.children if c.type == "arrow_expression_clause"), None)
        ret = m.child_by_field_name("returns") or m.child_by_field_name("type")
        is_bool = ret is not None and node_text(ret, self.src).strip() in {"bool", "Boolean"}
        result: dict = {}
        if body is not None:
            early: dict = {}
            if body.type == "block":
                for st in body.children:
                    if st.type == "if_statement" and st.child_by_field_name("alternative") is None:
                        cons, cond = st.child_by_field_name("consequence"), st.child_by_field_name("condition")
                        if cons is not None and cond is not None and self._failure_exit(cons, is_bool):
                            early = self._conj(early, self._check_names(cond, False, set()))
            covered = None
            if is_bool:
                if body.type == "arrow_expression_clause":
                    vals = [next((c for c in body.children if c.is_named), None)]
                else:
                    vals = []
                    for r in iter_nodes(body, FUNCTION_LIKE):
                        if r.type == "return_statement":
                            vs = [c for c in r.children if c.is_named]
                            vals.append(vs[-1] if vs else None)
                for v in vals:
                    if v is None:
                        continue
                    txt = node_text(v, self.src).strip()
                    if txt == "false":
                        continue
                    got = dict(early) if txt == "true" else self._conj(early, self._check_names(v, True, set()))
                    covered = got if covered is None else self._disj(covered, got)
            elif body.type == "block" and any(n.type in {"throw_statement", "throw_expression"} for n in iter_nodes(body, FUNCTION_LIKE)):
                covered = early
            if covered:
                names = {}
                for i, prm in enumerate(self._params(m)):
                    pn = prm.child_by_field_name("name")
                    if pn is not None and node_text(pn, self.src) in covered:
                        result[i] = covered[node_text(pn, self.src)]
        cache[m.id] = result
        return result

    def _write_events(self, scope) -> list:
        """(position, keys) for everything in the function that can change or rebind a value: assignments (plain,
        compound, deconstruction), ++/--, `out`/`ref` arguments, declarations and pattern / foreach / lambda variables."""
        cache = self.__dict__.setdefault("_wr_cache", {})
        if scope.id in cache:
            return cache[scope.id]
        ev = []

        def idents(n):
            return {node_text(i, self.src) for i in iter_nodes(n) if i.type == "identifier"}

        for n in iter_nodes(scope):
            t = n.type
            if t == "assignment_expression":
                left = n.child_by_field_name("left")
                if left is not None:
                    keys = {self._norm(left)}
                    if left.type in {"tuple_expression", "parenthesized_expression"} or "," in node_text(left, self.src):
                        keys |= idents(left)
                    ev.append((n.start_byte, keys))
            elif t in {"prefix_unary_expression", "postfix_unary_expression"} and re.search(r"\+\+|--", node_text(n, self.src)):
                ev.append((n.start_byte, {self._norm(n).replace("++", "").replace("--", "")}))
            elif t == "argument" and re.match(r"\s*(?:out|ref)\b", node_text(n, self.src)):
                ev.append((n.start_byte, idents(n) | {re.sub(r"^(?:out|ref)\s*(?:var|[\w<>\[\]?.]+\s+)?", "", node_text(n, self.src)).strip()}))
            elif t == "variable_declarator":
                nm = n.child_by_field_name("name") or next((c for c in n.children if c.type == "identifier"), None)
                if nm is not None:
                    ev.append((n.start_byte, {node_text(nm, self.src)}))
            elif t == "foreach_statement":
                left = n.child_by_field_name("left")
                if left is not None:
                    ev.append((n.start_byte, idents(left)))
            elif t in {"single_variable_designation", "catch_declaration"}:
                ev.append((n.start_byte, idents(n)))
            elif t == "parameter" and n.parent is not None and n.parent.parent is not None and n.parent.parent.type in {
                    "lambda_expression", "anonymous_method_expression", "local_function_statement"}:
                pn = n.child_by_field_name("name")
                if pn is not None:
                    ev.append((n.start_byte, {node_text(pn, self.src)}))
        cache[scope.id] = ev
        return ev

    def validated_at(self, node) -> dict:
        """{text: (needs_canonical, kinds)} for values a dominating check has validated where `node` sits: the branch of
        an `if` / ternary whose condition proves them, or an earlier `if` in an enclosing block whose failing branch
        cannot fall through. Any write to the value between the check and the use (assignment of any kind, `out` /
        `ref`, redeclaration, pattern or foreach variable), or anywhere in an enclosing loop, cancels the check."""
        cache = self.__dict__.setdefault("_valid_cache", {})
        if node.id in cache:
            return cache[node.id]
        found: list[tuple[dict, int]] = []
        a = node
        loops = []
        while a.parent is not None:
            par = a.parent
            if par.type in {"for_statement", "foreach_statement", "while_statement", "do_statement"}:
                loops.append(par)
            if par.type in {"if_statement", "conditional_expression", "while_statement"}:
                cond = par.child_by_field_name("condition")
                yes = par.child_by_field_name("consequence") or par.child_by_field_name("body")
                no = par.child_by_field_name("alternative")
                if cond is not None and a.id != cond.id:
                    if yes is not None and a.id == yes.id:
                        found.append((self._check_names(cond, True, set()), cond.end_byte))
                    elif no is not None and (a.id == no.id or (no.type == "else_clause" and any(c.id == a.id for c in no.children))):
                        found.append((self._check_names(cond, False, set()), cond.end_byte))
            if par.type in {"block", "switch_section", "compilation_unit", "global_statement"}:
                for sib in par.children:
                    if sib.id == a.id:
                        break
                    if sib.type == "if_statement":
                        cons = sib.child_by_field_name("consequence")
                        cond = sib.child_by_field_name("condition")
                        alt = sib.child_by_field_name("alternative")
                        if cond is not None and cons is not None and alt is None and self._always_exits(cons):
                            found.append((self._check_names(cond, False, set()), sib.end_byte))
                    elif sib.type == "expression_statement":
                        inv = next((c for c in sib.children if c.type == "invocation_expression"), None)
                        if inv is not None:  # `Validate(x);` a same-file helper that throws when x is bad
                            args = call_arguments(inv)
                            got: dict = {}
                            for m in self._local_callees(inv):
                                if any(x.type in {"throw_statement", "throw_expression"} for x in iter_nodes(m)):
                                    for i, (need, kinds) in self._validator_params(m).items():
                                        if i < len(args):
                                            ks = set(kinds)
                                            if "pathneed" in ks:
                                                ks.discard("pathneed")
                                                if self._canonical_expr(args[i]):
                                                    ks.add("path")
                                            if ks:
                                                self._mark(got, args[i], ks)
                            if self.xf is not None and not got:  # `Validate(x);` declared in another project file
                                for binds, vp in self.xf.validators(self, inv, True):
                                    for i, (need, kinds) in vp.items():
                                        arg = binds.get(i)
                                        if arg is not None and kinds:
                                            self._mark(got, arg, set(kinds))
                            if got:
                                found.append((got, sib.end_byte))
            if par.type in FUNCTION_LIKE:
                break
            a = par
        scope = a.parent if a.parent is not None and a.parent.type in FUNCTION_LIKE else None
        out: dict = {}
        if found and scope is not None:
            events = self._write_events(scope)
            loop_bodies = [lb for lb in (l.child_by_field_name("body") for l in loops) if lb is not None]
            for names, pos in found:
                for key, ent in names.items():
                    k = key.removeprefix("this.")

                    def hits(wkeys):
                        return any(w == k or w.startswith(k + ".") or k.startswith(w + ".") for w in wkeys if w)

                    lo = min(pos, self.__dict__.get("_derived_start", {}).get(k, pos))
                    if any(hits(wk) and lo <= wp < node.start_byte for wp, wk in events):
                        continue
                    root_name = k.split(".")[0]
                    if any(hits(wk) and lb.start_byte <= wp < lb.end_byte for wp, wk in events for lb in loop_bodies
                           if lb.start_byte <= pos < lb.end_byte and not self._declared_in(lb, root_name, pos)):
                        continue
                    self._put(out, key, ent[0], ent[1])
        cache[node.id] = out
        return out

    def _declared_in(self, block, name: str, before: int) -> bool:
        """`name` is declared inside `block` ahead of `before`: every pass through the loop body starts it afresh."""
        for d in iter_nodes(block):
            if d.type == "variable_declarator" and d.start_byte < before:
                dn = d.child_by_field_name("name") or next((c for c in d.children if c.type == "identifier"), None)
                if dn is not None and node_text(dn, self.src) == name:
                    return True
        return False

    def _clears(self, node, key: str) -> bool:
        """The value `key` read at `node` was validated by a check that protects the current sink class."""
        ent = self.validated_at(node).get(key)
        if ent is None and key.startswith("this."):
            ent = self.validated_at(node).get(key.removeprefix("this."))
        if not ent or ent[0]:
            return False
        kinds = ent[1] | ({"path"} if {"nodots", "norooted"} <= ent[1] else set()) | (
            {"url"} if {"slash", "nodouble"} <= ent[1] else set())
        return bool(kinds & CLEARS.get(self.sink_kind, GENERAL_ONLY))

    def _cleared(self, hit: str | None) -> bool:
        """The origin was stored / passed after a check that protects the current sink class (see seeds)."""
        return bool(hit) and self.sink_kind in self.origin_guard.get(hit, ())

    def _cleared_kinds(self, expr, scope) -> frozenset:
        """Sink classes under which `expr` is clean at this point, judged by re-reading it per sink class."""
        out = set()
        saved = self.sink_kind
        try:
            for k in ("path", "redirect", "ssrf", "xss", "ldap", "regex"):
                self.sink_kind = k
                if self.expr_taint(expr, self.tainted(scope)) is None:
                    out.add(k)
        finally:
            self.sink_kind = saved
        return frozenset(out)

    def expr_taint(self, expr, taint: dict[str, str]) -> str | None:
        """Origin description if expr carries tainted data into its value, else None."""
        t = expr.type
        if t in LITERAL_NODES:
            return None
        if self._lead and (t in {"interpolated_string_expression", "binary_expression", "conditional_expression", "object_creation_expression"} or (
                t == "invocation_expression" and invocation_name(expr, self.src)[1] in {"Format", "Concat", "Join"})):
            got = self._leading_core(expr, taint)
            if got is not _NH:
                return got
        if t == "identifier":
            name = node_text(expr, self.src)
            hit = self._timing(expr, taint, name, taint.get(name))
            if hit and (self._cleared(hit) or self._clears(expr, name)):
                return None
            if not hit and self.sql_flow:
                hit = self._getter_taint(expr, name)
                if hit:
                    return hit
            if hit or not taint:
                return hit
            pre = name + "."
            return next((v for k, v in taint.items() if k.startswith(pre)), None)
        txt = node_text(expr, self.src)
        if t == "member_access_expression":
            name = expr.child_by_field_name("name")
            if name is not None and node_text(name, self.src) in NON_PROPAGATING_MEMBERS:
                return None
            if self._is_request_source(txt) and not self._safe_server_var(expr):
                return f"HTTP request data '{short(txt, 60)}'"
            recv = expr.child_by_field_name("expression")
            if (name is not None and node_text(name, self.src) in {"Text", "Value"} and recv is not None
                    and node_text(recv, self.src).removeprefix("this.") in self.webform_inputs):
                return f"WebForms input '{short(txt, 60)}'"
            if name is not None and self._safe_member(node_text(name, self.src)):
                return None
            if self.sql_flow and name is not None and node_text(name, self.src) == "Claims" and recv is not None and                     re.search(r"(?:^|\.)(?:User|ClaimsPrincipal|Principal|CurrentUser)$", node_text(recv, self.src).replace(" ", "")):
                return f"identity claims '{short(txt, 50)}'"
            if self.sql_flow and name is not None and recv is not None:
                got = self._member_getter_taint(expr, recv, node_text(name, self.src))
                if got:
                    return got
            if self.xf is not None and name is not None and self.xf.safe_member(self, recv, node_text(name, self.src), expr):
                return None  # a number / bool / Guid / enum member of a DTO declared in another project file
            path = self._path(expr)
            if path is not None and (len(path) > 1 or node_text(recv, self.src) in {"this", "base"}):
                hit = self._lookup(path, taint) or self._typed_member_seed(expr, recv, name)
                if hit and (self._cleared(hit) or self._clears(expr, txt.replace(" ", ""))):
                    return None
                return hit
            return self.expr_taint(recv, taint) if recv is not None else None
        if t == "invocation_expression":
            _, name = invocation_name(expr, self.src)
            if name in MODEL_BINDERS and self._binds_request(expr):
                return f"request body bound by {name}()"
            if self.sql_flow and name in CLAIM_READERS and self._is_principal(expr) and not any(
                    ID_CLAIM_RE.search(node_text(a, self.src)) for a in call_arguments(expr)[:1]):
                return f"identity claim '{short(txt, 50)}'"  # a claim is text somebody chose (a tenant slug, a display name)
            if self.xf is not None:  # a method of another project file: its summary says what it returns (controls included)
                got = self.xf.call_value(self, expr, taint)
                if got is not NOT_RESOLVED:
                    return got
            if self.stored and name in READER_GETTERS and self._is_db_reader(expr):
                return f"database value '{short(txt, 50)}' (stored data)"
            if name in DECODERS:  # decode(encode(x)) gives x back: look through an encoder directly inside
                for a in call_arguments(expr)[:1]:
                    inner = a
                    while inner is not None and inner.type in {"argument", "parenthesized_expression"}:
                        inner = next((c for c in inner.children if c.is_named), None)
                    if inner is not None and inner.type == "invocation_expression" and invocation_name(inner, self.src)[1] in ENCODERS:
                        hit = next((h for h in (self.expr_taint(x, taint) for x in call_arguments(inner)[:1]) if h), None)
                        if hit:
                            return hit
            if name in {"Select", "ConvertAll"}:
                margs = call_arguments(expr)
                grp = margs[-1] if margs else None
                gname = node_text(grp, self.src).split(".")[-1] if grp is not None and grp.type in {"identifier", "member_access_expression"} else None
                if gname in CLASS_SANITIZERS and self.sink_kind in CLASS_SANITIZERS[gname]:
                    return None  # `parts.Select(Regex.Escape)`: every element goes through the encoder (method group)
            if name in DATA_DECODERS or (name == "Parse" and invocation_name(expr, self.src)[0].split(".")[-1] in DOCUMENT_TYPES):
                for a in call_arguments(expr)[:1]:  # decoding keeps the data: the value is just in another shape
                    hit = self.expr_taint(a, taint)
                    if hit:
                        return hit
            if name in CLASS_SANITIZERS and self._framework_call(expr):  # protects some sink classes only (an HTML encoder says nothing about a path)
                if self.sink_kind in CLASS_SANITIZERS[name] or (self.sink_kind in {None, "ldap"} and "general" in CLASS_SANITIZERS[name]):
                    return None
                for a in call_arguments(expr)[:1]:  # any other sink class: the value passes through unchanged
                    hit = self.expr_taint(a, taint)
                    if hit:
                        return hit
            elif (name in NUMERIC_SANITIZERS and not self._local_callees(expr)) or name in {"nameof", "GetType"}:
                return None
            elif SANITIZER_NAME_RE.match(name) and not self._body_callees(expr):
                # The body is not visible: the name makes the finding weaker (low), it does not remove it.
                for a in call_arguments(expr)[:1]:
                    hit = self.expr_taint(a, taint)
                    if hit and UNVERIFIED not in hit:
                        return f"{hit} {UNVERIFIED} {name}())"
                    if hit:
                        return hit
                return None
            elif self._regex_strip(expr):
                return None  # Regex.Replace(x, "[^a-z0-9_-]", ""): only characters that are safe in any sink survive
            fn = expr.child_by_field_name("function")
            if name in MESSAGE_PULLS and fn is not None and fn.type == "member_access_expression":
                rt = self.expr_type(fn.child_by_field_name("expression"), expr)
                if rt and type_core(rt) in MESSAGE_PULL_CLIENTS:
                    return f"received message '{short(txt, 40)}'"
            if name in REDUCERS_NON_TEXT:
                return None  # a count / sum / truth value carries no text
            if QUEUE_PULL_RE.match(name or "") and self._in_background_worker(expr) and fn is not None and                     fn.type == "member_access_expression" and not self._body_callees(expr):
                return f"queued message '{short(txt, 40)}'"  # a worker loop taking its next job from an injected queue
            if name in PROJECTION_METHODS and any(
                    a.type in {"identifier", "member_access_expression"} and node_text(a, self.src).split(".")[-1] in NUMERIC_SANITIZERS
                    for a in call_arguments(expr)):
                return None  # `.Select(int.Parse)`: the method group turns each item into a number
            if name in PROJECTION_METHODS:
                lam = next((a for a in call_arguments(expr) if a.type in {"lambda_expression", "anonymous_method_expression"}), None)
                if lam is not None:
                    recv = fn.child_by_field_name("expression" if fn.type == "member_access_expression" else "condition") if (
                        fn is not None and fn.type in {"member_access_expression", "conditional_access_expression"}) else None
                    return self._lambda_result(lam, taint, self.expr_taint(recv, taint) if recv is not None else None)
            if fn is not None and fn.type in {"member_access_expression", "conditional_access_expression"}:
                recv = fn.child_by_field_name("expression" if fn.type == "member_access_expression" else "condition")
                hit = self.expr_taint(recv, taint) if recv is not None else None
                if hit:
                    return hit
            # Intra-procedural: arguments only flow through well-known string/path builders. The result of the
            # project's own helpers is unknown (often validated/resolved), so it is not assumed tainted.
            if name in STRING_BUILDERS:
                for a in call_arguments(expr):
                    hit = self.expr_taint(a, taint)
                    if hit:
                        return hit
            args = call_arguments(expr)
            if fn is not None and fn.type == "identifier" and not self._local_callees(expr):
                lams = self._delegate_lambdas(fn)  # `var f = Make("x"); f(value)`: the lambda a local delegate holds
                if lams:
                    origin = next((h for h in (self.expr_taint(a, taint) for a in args) if h), None)
                    for lam in lams:
                        hit = self._lambda_result(lam, taint, origin)
                        if hit:
                            return hit
            for m in self._local_callees(expr):
                for i in self.returns_param(m):
                    if i < len(args):
                        hit = self.expr_taint(args[i], taint)
                        if hit:
                            return f"{hit} -> returned by {name}()" + self._members_note(m, i)
                src = self.returns_source(m)
                if src:
                    return f"{src} -> returned by {name}()"
            return None
        if t == "element_access_expression":
            if self._is_request_source(txt) and not self._safe_server_var(expr):
                return f"HTTP request data '{short(txt, 60)}'"
            recv = expr.child_by_field_name("expression")
            if self.xf is not None and "Items" in txt:
                got = self.xf.items_value(self, expr)  # HttpContext.Items: request data a filter / middleware stored
                if got:
                    return got
            if self.stored and recv is not None and self._is_db_reader(expr, recv):
                return f"database value '{short(txt, 50)}' (stored data)"
            return self.expr_taint(recv, taint) if recv is not None else None
        if t == "binary_expression":
            op = expr.child_by_field_name("operator")
            if op is not None and node_text(op, self.src) in COMPARISON_OPS:
                return None
        if t in {"is_pattern_expression", "is_expression", "typeof_expression", "sizeof_expression",
                 "default_expression", "lambda_expression", "anonymous_method_expression"}:
            return None
        if t == "conditional_expression":
            branches = [expr.child_by_field_name("consequence"), expr.child_by_field_name("alternative")]
            for b in branches:
                if b is not None:
                    hit = self.expr_taint(b, taint)
                    if hit:
                        return hit
            return None
        if t == "switch_expression":
            for arm in expr.children:
                if arm.type == "switch_expression_arm":
                    vals = [c for c in arm.children if c.is_named]
                    if vals:
                        hit = self.expr_taint(vals[-1], taint)
                        if hit:
                            return hit
            return None
        if t == "cast_expression":
            ctype = expr.child_by_field_name("type")
            if ctype is not None and node_text(ctype, self.src) in {"int", "long", "Guid", "bool", "double", "decimal"}:
                return None
        for c in expr.children:
            if c.is_named:
                hit = self.expr_taint(c, taint)
                if hit:
                    return hit
        return None

    def _is_request_source(self, txt: str) -> bool:
        return bool(REQUEST_SOURCE_RE.search(txt) or (self._req_re is not None and self._req_re.search(txt)))

    def _safe_member(self, name: str) -> bool:
        """A property that every same-file declaration types as a number / bool / Guid / enum cannot carry an injection."""
        types = self.prop_types.get(name)
        return bool(types) and all(t in SAFE_TYPE_NAMES or t in self.enum_names for t in types)

    def _is_db_reader(self, expr, recv=None) -> bool:
        """`reader.GetString(i)` / `reader["col"]` where `reader` is declared as a data reader or built by
        ExecuteReader() in this file."""
        if recv is None:
            fn = expr.child_by_field_name("function")
            recv = fn.child_by_field_name("expression") if fn is not None and fn.type == "member_access_expression" else None
        if recv is None or recv.type != "identifier":
            return False
        return any(DB_READER_RE.search(t) for t in declared_type_names(expr, node_text(recv, self.src), self.src))

    def _safe_server_var(self, expr) -> bool:
        """`Request.ServerVariables["REMOTE_ADDR"]` and other keys the web server fills in itself."""
        node = expr
        for _ in range(3):
            txt = node_text(node, self.src)
            if "ServerVariables" not in txt:
                return False
            # Only the access that directly wraps ServerVariables counts; never a larger expression.
            if SERVER_VAR_SAFE_RE.match(txt):
                return True
            if node.parent is None:
                return False
            node = node.parent
        return False

    def typed_safe_names(self, scope) -> set[str]:
        """Locals/params that hold numeric, bool or Guid values (cannot carry injection payloads)."""
        out: set[str] = set()
        curr = scope
        while curr is not None:
            for n in iter_nodes(curr, FUNCTION_LIKE):
                if n.type == "parameter":
                    ptype, name = n.child_by_field_name("type"), n.child_by_field_name("name")
                    if ptype is not None and name is not None and SAFE_TYPE_RE.match(node_text(ptype, self.src).replace(" ", "")):
                        out.add(node_text(name, self.src))
                elif n.type == "variable_declaration":
                    dtype = n.child_by_field_name("type")
                    dtxt = node_text(dtype, self.src).replace(" ", "") if dtype is not None else ""
                    for d in n.children:
                        if d.type != "variable_declarator":
                            continue
                        name = d.child_by_field_name("name")
                        vals = [c for c in d.children if c.is_named and c is not name]
                        if name is None:
                            continue
                        if SAFE_TYPE_RE.match(dtxt):
                            out.add(node_text(name, self.src))
                        elif vals and vals[-1].type == "invocation_expression":
                            recv, meth = invocation_name(vals[-1], self.src)
                            if meth in {"Parse", "ToInt32", "ToInt64", "NewGuid"} and (
                                    recv.split(".")[-1] in SAFE_TYPE_NAMES or meth.startswith("To") or meth == "NewGuid"):
                                out.add(node_text(name, self.src))
            curr = self.scope_of(curr)
        return out

    def guarded_names(self, scope, patterns: list[re.Pattern]) -> set[str]:
        """Local names that appear in an if/guard condition together with a validation pattern."""
        if scope is None:
            return set()
        body = scope.child_by_field_name("body") or scope
        guarded = set()
        for n in iter_nodes(body, FUNCTION_LIKE):
            cond = None
            if n.type in {"if_statement", "while_statement"}:
                cond = n.child_by_field_name("condition")
            elif n.type == "invocation_expression":
                _, name = invocation_name(n, self.src)
                if name.lower().startswith(("validate", "ensure", "assert", "throwif", "guard")):
                    cond = n
            if cond is None:
                continue
            ctext = node_text(cond, self.src)
            if any(p.search(ctext) for p in patterns):
                for idn in iter_nodes(cond):
                    if idn.type == "identifier":
                        guarded.add(node_text(idn, self.src))
        return guarded


def stored_taint(ctx: dict, node, expr) -> str | None:
    """Second-order origin of `expr` (a value read back from the database), or None. A separate analyzer so that
    only the rules that opt in (XSS, LDAP, XPath) ever see database values as a source; they report it as low."""
    if expr is None:
        return None
    ta = ctx.get("_stored_taint")
    if ta is None:
        base = ctx["taint"]
        has_reader = b"DataReader" in base.src or b"ExecuteReader" in base.src
        ta = ctx["_stored_taint"] = TaintAnalyzer(base.root, base.src, stored=True) if has_reader else False
    if not ta:
        return None
    scope = ta.scope_of(node)
    if scope is None:
        return None
    ta.sink_kind = ctx["taint"].sink_kind  # the same sink class as the rule that asks
    origin = ta.expr_taint(expr, ta.tainted(scope))
    return origin if origin and "(stored data)" in origin else None


def _tree_root(node):
    while node.parent is not None:
        node = node.parent
    return node


def flag_default(expr, src: bytes, taint=None) -> bool | None:
    """Value a bool setting has when nobody sets it: `opts.Flag`, `_settings.Flag` or `Flag` naming a bool
    property / field declared in this file (initializer literal, else false). None when the member is not a bool
    declared here, or when this file assigns it a different value somewhere (it can change at run time)."""
    if expr is None:
        return None
    while expr.type == "parenthesized_expression":
        inner = [c for c in expr.children if c.is_named]
        if not inner:
            return None
        expr = inner[0]
    if expr.type == "member_access_expression":
        nm = expr.child_by_field_name("name")
    elif expr.type == "identifier":
        nm = expr
    else:
        return None
    if nm is None:
        return None
    name = node_text(nm, src)
    root = _tree_root(expr)
    default = None
    owner = None
    if taint is not None and expr.type == "member_access_expression":
        recv = expr.child_by_field_name("expression")
        owner = taint.expr_type(recv, expr) if recv is not None else None

    def in_owner(n) -> bool:
        if not owner:
            return True
        cls = enclosing(n, {"class_declaration", "record_declaration", "struct_declaration"})
        cn = cls.child_by_field_name("name") if cls is not None else None
        return cn is not None and node_text(cn, src) == owner

    for n in iter_nodes(root):
        if n.type in {"property_declaration", "field_declaration"} and not in_owner(n):
            continue
        if n.type == "property_declaration":
            nn = n.child_by_field_name("name")
            tn = n.child_by_field_name("type")
            if nn is None or node_text(nn, src) != name or tn is None or node_text(tn, src).strip() not in {"bool", "Boolean"}:
                continue
            val = n.child_by_field_name("value")
            if val is None:
                val = next((c for c in n.children if c.type == "equals_value_clause"), None)
                val = next((c for c in val.children if c.is_named), None) if val is not None else None
            txt = node_text(val, src).strip() if val is not None else "false"
            if txt not in {"true", "false"}:
                return None
            if default is not None and default != (txt == "true"):
                return None
            default = txt == "true"
        elif n.type == "field_declaration":
            for d in iter_nodes(n):
                if d.type == "variable_declarator" and any(c.type == "identifier" and node_text(c, src) == name for c in d.children):
                    decl = n.child_by_field_name("type") or next((c for c in n.children if c.type == "variable_declaration"), None)
                    if decl is None or "bool" not in node_text(decl, src).split("=")[0].split():
                        continue
                    kids = [c for c in d.children if c.is_named and c.type != "identifier"]
                    lit = kids[-1] if kids else None
                    txt = node_text(lit, src).lstrip("= ").strip() if lit is not None else "false"
                    if txt not in {"true", "false"}:
                        return None
                    default = txt == "true"
    if default is None:
        return None
    for n in iter_nodes(root):
        if n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            lt = node_text(left, src).strip() if left is not None else ""
            if owner and "." not in lt.removeprefix("this.") and not in_owner(n):
                continue  # a bare `Flag = ..` inside some other class sets that class's own member
            if left is not None and lt.split(".")[-1].strip() == name:
                right = n.child_by_field_name("right")
                if right is None or node_text(right, src).strip() != ("true" if default else "false"):
                    return None
    return default


BRANCHY = {"if_statement", "else_clause", "switch_statement", "switch_section", "for_statement", "foreach_statement",
           "while_statement", "do_statement", "try_statement", "catch_clause", "conditional_expression",
           "lambda_expression", "local_function_statement", "switch_expression_arm"}


def resolve_values(expr, src: bytes, depth: int = 8, calls: bool = False) -> list:
    """What a small value expression can hold at this point, as a list of expression nodes. A local resolves to the
    last assignment that always runs before the use plus every branch-only assignment after it (so an insecure
    value overwritten by a secure one before the use drops out, while a value set inside an `if` stays possible).
    Ternary and `??` arms are expanded. Anything else resolves to itself."""
    if expr is None:
        return []
    t = expr.type
    if t == "parenthesized_expression":
        inner = [c for c in expr.children if c.is_named]
        return resolve_values(inner[0], src, depth, calls) if inner else [expr]
    if t == "conditional_expression":
        arms = [expr.child_by_field_name("consequence"), expr.child_by_field_name("alternative")]
        return [v for a in arms if a is not None for v in resolve_values(a, src, depth, calls)]
    if t == "binary_expression" and node_text(expr.child_by_field_name("operator"), src) == "??" if expr.child_by_field_name("operator") is not None else False:
        return [v for a in (expr.child_by_field_name("left"), expr.child_by_field_name("right")) if a is not None
                for v in resolve_values(a, src, depth, calls)]
    if depth > 0 and calls and t in {"member_access_expression", "element_access_expression", "invocation_expression"}:
        got = _resolve_structured(expr, src, depth, calls)
        if got:
            return got
    if t != "identifier" or depth <= 0:
        return [expr]
    name = node_text(expr, src)
    scope = enclosing(expr, {"method_declaration", "local_function_statement", "lambda_expression", "constructor_declaration",
                             "accessor_declaration", "operator_declaration"})
    if scope is None:
        return [expr]
    events = []  # (start, rhs node, conditional?)
    for n in iter_nodes(scope):
        if n.start_byte >= expr.start_byte:
            continue
        rhs = None
        if n.type == "variable_declarator" and n.child_by_field_name("name") is None:
            pat = next((c for c in n.children if c.type == "tuple_pattern"), None)  # var (a, b) = (x, y)
            val = next((c for c in n.children if c.is_named and c is not pat and c.type != "bracketed_argument_list"), None)
            if val is not None and val.type == "equals_value_clause":
                val = next((c for c in val.children if c.is_named), None)
            if pat is not None and val is not None and val.type == "tuple_expression":
                names = [c for c in pat.children if c.is_named]
                elems = [c for c in val.children if c.is_named]
                for i, c in enumerate(names):
                    if node_text(c, src) == name and i < len(elems):
                        e = elems[i]
                        rhs = next((x for x in e.children if x.is_named), e) if e.type == "argument" else e
        elif n.type == "variable_declarator":
            nm = n.child_by_field_name("name") or next((c for c in n.children if c.type == "identifier"), None)
            if nm is not None and node_text(nm, src) == name:
                vals = [c for c in n.children if c.is_named and c.id != nm.id]
                rhs = vals[-1] if vals else None
                if rhs is not None and rhs.type == "equals_value_clause":
                    rhs = next((c for c in rhs.children if c.is_named), None)
        elif n.type == "assignment_expression":
            left = n.child_by_field_name("left")
            op = n.child_by_field_name("operator")
            if left is not None and left.type == "identifier" and node_text(left, src) == name and \
                    (op is None or node_text(op, src) == "="):
                rhs = n.child_by_field_name("right")
        if rhs is None:
            continue
        cond = False
        a = n.parent
        while a is not None and a.id != scope.id:
            if a.type in BRANCHY and not (a.start_byte <= expr.start_byte and expr.end_byte <= a.end_byte):
                cond = True
                break
            a = a.parent
        events.append((n.start_byte, rhs, cond))
    if not events:
        return [expr]
    events.sort(key=lambda e: e[0])
    last = max((i for i, e in enumerate(events) if not e[2]), default=0)
    keep = [e[1] for i, e in enumerate(events) if i >= last]
    return [v for r in keep for v in resolve_values(r, src, depth - 1, calls)]


def _resolve_structured(expr, src: bytes, depth: int, calls: bool) -> list:
    """Values carried through a same-file helper return, an object / collection initializer member or a list element:
    `Pass(x)`, `new S { V = x }.V`, `o.V` (o built with an initializer), `list[0]` (list filled with Add)."""
    t = expr.type
    scope = enclosing(expr, {"method_declaration", "local_function_statement", "lambda_expression", "constructor_declaration",
                             "accessor_declaration", "operator_declaration"})
    if t == "invocation_expression":
        fn = expr.child_by_field_name("function")
        if fn is None or fn.type != "identifier":
            return []
        cls = enclosing(expr, {"class_declaration", "struct_declaration", "record_declaration"})
        if cls is None:
            return []
        cands = [m for m in iter_nodes(cls) if m.type == "method_declaration" and node_text(m.child_by_field_name("name"), src) == node_text(fn, src)]
        args = call_arguments(expr)
        cands = [m for m in cands if len([p for p in m.child_by_field_name("parameters").children if p.type == "parameter"]) == len(args)]
        if len(cands) != 1:
            return []
        m = cands[0]
        params = [p for p in m.child_by_field_name("parameters").children if p.type == "parameter"]
        pnames = [node_text(p.child_by_field_name("name"), src) for p in params]
        body = m.child_by_field_name("body") or next((c for c in m.children if c.type == "arrow_expression_clause"), None)
        if body is None:
            return []
        rets = [next((c for c in body.children if c.is_named), None)] if body.type == "arrow_expression_clause" else [
            next((c for c in r.children if c.is_named), None) for r in iter_nodes(body) if r.type == "return_statement"]
        out = []
        for r in rets:
            if r is None:
                return []
            for v in resolve_values(r, src, depth - 1, calls):
                if v.type == "identifier" and node_text(v, src) in pnames:
                    a = args[pnames.index(node_text(v, src))]
                    out += resolve_values(a, src, depth - 1, calls)
                else:
                    out.append(v)
        return out
    if t == "member_access_expression":
        recv = expr.child_by_field_name("expression")
        mname = node_text(expr.child_by_field_name("name"), src)
        objs = [recv] if recv is not None and recv.type == "object_creation_expression" else (
            resolve_values(recv, src, depth - 1, calls) if recv is not None and recv.type == "identifier" else [])
        out = []
        for o in objs:
            if o.type != "object_creation_expression":
                continue
            init = next((c for c in o.children if c.type == "initializer_expression"), None)
            for a in (init.children if init is not None else []):
                if a.type == "assignment_expression" and node_text(a.child_by_field_name("left"), src) == mname:
                    out += resolve_values(a.child_by_field_name("right"), src, depth - 1, calls)
        return out
    if t == "element_access_expression" and scope is not None:
        recv = expr.child_by_field_name("expression")
        if recv is None or recv.type != "identifier":
            return []
        name = node_text(recv, src)
        out = []
        for n in iter_nodes(scope):
            if n.start_byte >= expr.start_byte or n.type != "invocation_expression":
                continue
            fn = n.child_by_field_name("function")
            if fn is not None and fn.type == "member_access_expression" and node_text(fn.child_by_field_name("expression"), src) == name                     and node_text(fn.child_by_field_name("name"), src) in {"Add", "Insert", "Push", "Enqueue"}:
                a = call_arguments(n)
                if a:
                    out += resolve_values(a[-1], src, depth - 1, calls)
        return out
    return []


class BoundaryTaint(TaintAnalyzer):
    """Weak source tier: the parameters of a public method (string or an in-file data type) are caller-supplied. Used only
    by sinks where building query text out of any non-constant value is the defect (JSON filter text)."""

    def _seed_params(self, scope, call_site: bool = True) -> dict[str, str]:
        out = super()._seed_params(scope, call_site)
        if scope.type != "method_declaration":
            return out
        mods = {node_text(c, self.src) for c in scope.children if c.type == "modifier"}
        cls = self.class_of(scope)
        if "public" not in mods or cls is None or {"private", "protected"} & {
                node_text(c, self.src) for c in cls.children if c.type == "modifier"}:
            return out
        for prm in self._params(scope):
            pn, pt = prm.child_by_field_name("name"), prm.child_by_field_name("type")
            if pn is None or pt is None:
                continue
            ttxt = node_text(pt, self.src).replace(" ", "")
            core = type_core(ttxt)
            if TEXT_TYPE_RE.match(ttxt) or (core in self.classes_by_name and self.is_data_type(core)):
                out.setdefault(node_text(pn, self.src), f"caller-supplied parameter '{node_text(pn, self.src)}' of public method")
        return out
