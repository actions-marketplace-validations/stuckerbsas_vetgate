"""Syntax-tree helpers for vetgate/money.py (roadmap 6.20 v1).

money.py started as text heuristics. This module gives it the parts that regex got wrong, read from the tree-sitter
tree each language pack already built (no second parse):

- function spans: which `{` opens a function body (not a typed return `(): { a: number } {`, a field initializer
  `new X(opts) { ... }`, a PHP `match (...) {`);
- member calls: receiver chain + method name, only real calls (not a declaration `void IGateway.Charge(`, not text in a
  comment or a string), C# generic calls `ChargeAsync<T>(...)` and `x?.Send(...)` included;
- numeric literals: `100`, `100.0`, `100m`, `100M`, `1_00` read as numbers, only in code.

`build()` returns None (money.py then keeps its regex path) when no tree is given, when the tree has parse errors, or
when the decoded text is not the exact UTF-8 decoding of the parsed bytes (offsets would not line up).
"""
import re

FN_TYPES = {
    "csharp": {"method_declaration", "constructor_declaration", "destructor_declaration", "local_function_statement",
               "lambda_expression", "anonymous_method_expression", "operator_declaration",
               "conversion_operator_declaration"},
    "nodejs": {"function_declaration", "function_expression", "function", "generator_function_declaration",
               "generator_function", "arrow_function", "method_definition"},
    "php": {"function_definition", "method_declaration", "anonymous_function", "anonymous_function_creation_expression",
            "arrow_function"},
}
BODY_TYPES = {"block", "statement_block", "compound_statement"}
CALL_TYPES = {"call_expression", "invocation_expression", "member_call_expression", "nullsafe_member_call_expression",
              "scoped_call_expression"}
NAME_TYPES = {"identifier", "property_identifier", "name", "variable_name", "this", "this_expression", "super",
              "base_expression", "predefined_type", "relative_scope", "private_property_identifier"}
MEMBER_TYPES = {"member_expression", "member_access_expression", "nullsafe_member_access_expression"}
NUM_TYPES = {"integer_literal", "real_literal", "number", "integer", "float"}
STRING_TYPES = {"string", "string_literal", "verbatim_string_literal", "raw_string_literal", "interpolated_string_expression",
                "template_string", "encapsed_string", "heredoc", "nowdoc", "character_literal", "string_content"}
OPERAND_TYPES = MEMBER_TYPES | NAME_TYPES | {"subscript_expression", "element_access_expression",
                                             "scoped_property_access_expression"}


class CallMatch:
    """Same surface as a CALL_RE match: start() / start("meth") / end() (just after the `(`) / group()."""
    __slots__ = ("_start", "_meth", "_paren", "recv", "meth")

    def __init__(self, start, meth_start, paren, recv, meth):
        self._start, self._meth, self._paren, self.recv, self.meth = start, meth_start, paren, recv, meth

    def start(self, g=None):
        return self._meth if g == "meth" else self._start

    def end(self):
        return self._paren + 1

    def group(self, g=0):
        return {"recv": self.recv, "meth": self.meth}.get(g, f"{self.recv}{self.meth}(")


class Ast:
    def __init__(self, root, src: bytes, code: str, lang: str):
        self.root, self.src, self.code, self.lang = root, src, code, lang
        self.b2c = None
        if len(src) != len(code):
            b2c = [0] * (len(src) + 1)
            bi = 0
            for ci, ch in enumerate(code):
                k = len(ch.encode("utf-8"))
                for j in range(k):
                    b2c[bi + j] = ci
                bi += k
            b2c[len(src)] = len(code)
            self.b2c = b2c
        self._nodes = None
        self._calls = None

    def c(self, b: int) -> int:
        return b if self.b2c is None else self.b2c[b]

    def text(self, n) -> str:
        return self.src[n.start_byte:n.end_byte].decode("utf-8", errors="ignore")

    def _index(self):
        """One walk: the call nodes and the binary expressions by operator, in document order (not every node)."""
        if self._nodes is None:
            calls, bins, stack = [], {}, [self.root]
            while stack:
                n = stack.pop()
                if n.type in CALL_TYPES:
                    calls.append(n)
                elif n.type == "binary_expression":
                    o = n.child_by_field_name("operator")
                    if o is not None:
                        bins.setdefault(self.text(o).strip(), []).append(n)
                stack.extend(reversed(n.children))
            self._nodes = (calls, bins)
        return self._nodes

    # ------------------------------------------------------------ functions

    def functions(self, m: str) -> list[tuple[int, int]]:
        """Outermost function bodies, as (header start, body end) char spans; the header starts after the previous
        `;` / `{` / `}`, like the regex version, so the rules see the same signature text."""
        fn_types = FN_TYPES.get(self.lang, set())
        bodies, stack = [], [self.root]
        while stack:
            n = stack.pop()
            if n.type in fn_types:
                body = n.child_by_field_name("body")
                if body is not None and body.type in BODY_TYPES:
                    bodies.append(body)
                    continue
            stack.extend(reversed(n.children))
        out = []
        for body in sorted(bodies, key=lambda x: x.start_byte):
            i = self.c(body.start_byte)
            head = max(m.rfind(";", 0, i), m.rfind("}", 0, i), m.rfind("{", 0, i)) + 1
            out.append((head, self.c(body.end_byte)))
        return out

    # ------------------------------------------------------------ calls

    def _name(self, n) -> str:
        if n.type == "generic_name":
            for ch in n.named_children:
                if ch.type == "identifier":
                    return self.text(ch)
        if n.type == "qualified_name":  # `Stripe\Charge` -> `Charge` (the regex receiver never crossed a `\`)
            return self.text(n).split("\\")[-1].strip()
        return self.text(n).strip()

    def _sep(self, obj, name) -> str:
        return "".join(self.src[obj.end_byte:name.start_byte].decode("utf-8", errors="ignore").split())

    def _chain(self, n, used: set):
        """(text, start byte) of the receiver chain that ends at n, or None. Like the regex receiver: names joined by
        `.` / `?.` / `->` / `::`, calls only with empty arguments (`a.b().c`); anything else ends the chain."""
        t = n.type
        if t in NAME_TYPES or t in ("generic_name", "qualified_name"):
            return self._name(n), n.start_byte
        if t in MEMBER_TYPES:
            obj = n.child_by_field_name("object") or n.child_by_field_name("expression")
            name = n.child_by_field_name("property") or n.child_by_field_name("name")
            if obj is None or name is None:
                return None
            c = self._chain(obj, used)
            if c is None:
                return self._name(name), name.start_byte
            return c[0] + self._sep(obj, name) + self._name(name), c[1]
        if t in CALL_TYPES or t == "function_call_expression":
            args = n.child_by_field_name("arguments")
            if args is None or "".join(self.text(args).split()) != "()":
                return None
            fn = n.child_by_field_name("function")
            if fn is not None and (fn.type in NAME_TYPES or fn.type == "qualified_name"):  # `getClient().send(`
                used.add(n.id)
                return self._name(fn) + "()", fn.start_byte
            if t == "function_call_expression":
                return None
            parts = self._call_parts(n, used)
            if parts is None:
                return None
            recv, recv_start, meth, _ = parts
            used.add(n.id)
            return f"{recv}{meth}()", (recv_start if recv else n.start_byte)
        return None

    def _call_parts(self, call, used: set):
        """(receiver text with its trailing separator, receiver start byte, method name, method start byte)."""
        t = call.type
        if t in ("member_call_expression", "nullsafe_member_call_expression", "scoped_call_expression"):
            obj = call.child_by_field_name("object") or call.child_by_field_name("scope")
            name = call.child_by_field_name("name")
        else:
            fn = call.child_by_field_name("function")
            if fn is None:
                return None
            if fn.type == "conditional_access_expression":  # C# `x?.Send(...)`
                obj = fn.child_by_field_name("condition") or (fn.named_children[0] if fn.named_children else None)
                binding = next((ch for ch in fn.named_children if ch.type == "member_binding_expression"), None)
                name = binding.child_by_field_name("name") if binding is not None else None
                if obj is None or name is None:
                    return None
                c = self._chain(obj, used)
                if c is None:
                    return "", name.start_byte, self._name(name), name.start_byte
                return c[0] + "?.", c[1], self._name(name), name.start_byte
            if fn.type not in MEMBER_TYPES:
                return None
            obj = fn.child_by_field_name("object") or fn.child_by_field_name("expression")
            name = fn.child_by_field_name("property") or fn.child_by_field_name("name")
        if obj is None or name is None:
            return None
        c = self._chain(obj, used)
        if c is None:
            return "", name.start_byte, self._name(name), name.start_byte
        return c[0] + self._sep(obj, name), c[1], self._name(name), name.start_byte

    def calls(self) -> list[CallMatch]:
        """Member calls with a receiver, in document order. A call that is only a link of a longer chain
        (`a.b()` in `a.b().c(x)`) is not reported on its own, as with the regex."""
        if self._calls is None:
            used, found = set(), []
            for n in self._index()[0]:
                parts = self._call_parts(n, used)
                if parts is None or not parts[0]:
                    continue
                args = n.child_by_field_name("arguments")
                if args is None:
                    continue
                recv, rs, meth, ms = parts
                found.append((n.id, CallMatch(self.c(rs), self.c(ms), self.c(args.start_byte), recv, meth)))
            self._calls = sorted((cm for nid, cm in found if nid not in used), key=lambda x: (x.start(), x.start("meth")))
        return self._calls

    def calls_in(self, a: int, b: int) -> list[CallMatch]:
        return [cm for cm in self.calls() if a <= cm.start() < b]

    # ------------------------------------------------------------ numbers and operands

    def num(self, n):
        if n is None or n.type not in NUM_TYPES:
            return None
        t = self.text(n).replace("_", "").strip()
        try:
            if t[:2].lower() == "0x":
                return float(int(t.rstrip("uUlL"), 16))
            return float(t.rstrip("mMdDfFlLuU"))
        except ValueError:
            return None

    def binaries(self, op: str, a: int = 0, b: int | None = None):
        for n in self._index()[1].get(op, ()):
            s = self.c(n.start_byte)
            if s < a or (b is not None and s >= b):
                continue
            yield n

    def code_names(self, n) -> list[str]:
        """Identifier leaves of n in order, string contents left out (`$data['amount']` -> ['data'])."""
        out, stack = [], [n]
        while stack:
            x = stack.pop()
            if x.type in STRING_TYPES:
                continue
            if x.child_count == 0:
                if x.type in NAME_TYPES or x.type == "identifier":
                    out.append(self.text(x).lstrip("$"))
                continue
            stack.extend(reversed(x.children))
        return [o for o in out if re.match(r"[A-Za-z_]", o)]

    @staticmethod
    def rightmost(n):
        """`a * b * price` -> `price`: the operand that sits next to the operator on its left."""
        while n is not None and n.type == "binary_expression":
            n = n.child_by_field_name("right")
        return n

    @staticmethod
    def leftmost(n):
        while n is not None and n.type == "binary_expression":
            n = n.child_by_field_name("left")
        return n


def build(root, source, code: str, lang: str):
    if root is None or source is None or lang not in FN_TYPES or root.has_error:
        return None
    try:
        if source.decode("utf-8") != code:
            return None
    except UnicodeDecodeError:
        return None
    return Ast(root, source, code, lang)
