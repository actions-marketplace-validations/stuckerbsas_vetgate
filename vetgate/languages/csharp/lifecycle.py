"""Object lifecycle inside one file: is a permissive setting overwritten by a secure one before the object is used?

`new XmlReaderSettings { DtdProcessing = Parse }` is only a weakness if the object reaches the parser as built. When
the same file later assigns the secure value to the same property of the same object (in the same method, or inside a
same-file helper the object is passed to, or in a helper that receives the factory's result), the weak value never
takes effect. Nothing here looks at names: it follows the variable, the call arguments and the return value.
"""
from .common import call_arguments, enclosing, invocation_name, iter_nodes, node_text

BRANCHY = {"if_statement", "else_clause", "switch_statement", "switch_section", "for_statement", "foreach_statement",
           "while_statement", "do_statement", "try_statement", "catch_clause", "conditional_expression",
           "lambda_expression", "local_function_statement", "switch_expression_arm", "conditional_access_expression"}
METHODS = {"method_declaration", "local_function_statement", "constructor_declaration", "lambda_expression",
           "accessor_declaration"}


def _root_and_path(left, src: bytes):
    """`h.SslOptions.Callback` -> ("h", "SslOptions.Callback"); `Callback` / `this.Callback` -> (None, "Callback")."""
    parts = node_text(left, src).replace(" ", "").replace("?", "").split(".")
    if parts and parts[0] == "this":
        parts = parts[1:]
    if len(parts) >= 2:
        return parts[0], ".".join(parts[1:])
    return None, ".".join(parts)


def _unconditional(node, scope) -> bool:
    a = node.parent
    while a is not None and a.id != scope.id:
        if a.type in BRANCHY:
            return False
        a = a.parent
    return True


def _body(m):
    return m.child_by_field_name("body") or next((c for c in m.children if c.type == "arrow_expression_clause"), None)


class Lifecycle:
    def __init__(self, taint, src: bytes):
        self.t = taint
        self.src = src
        self._busy: set = set()

    # ------------------------------------------------------------------ public
    def overridden(self, assign, is_secure) -> bool:
        """True when the assignment (or object-initializer member) `assign` is followed by a secure write to the same
        property of the same object before the object is used. `is_secure(right_node)` judges the new value."""
        src = self.src
        if assign.type == "assignment_expression":
            left = assign.child_by_field_name("left")
            if left is None:
                return False
            root, path = _root_and_path(left, src)
            if root is None:
                return False
            scope = enclosing(assign, METHODS)
            return scope is not None and self._holder_hardened(root, path, scope, assign.end_byte, is_secure, 3)
        return False

    def initializer_overridden(self, member, path: str, is_secure) -> bool:
        """`member` is an `X = v` entry of an object initializer."""
        init = member.parent
        creation = init.parent if init is not None else None
        if creation is None or creation.type != "object_creation_expression":
            return False
        scope = enclosing(creation, METHODS)
        if scope is None:
            return False
        p = creation.parent
        if p is not None and p.type == "equals_value_clause":
            p = p.parent
        if p is not None and p.type == "variable_declarator":
            nm = p.child_by_field_name("name") or next((c for c in p.children if c.type == "identifier"), None)
            return nm is not None and self._holder_hardened(node_text(nm, self.src), path, scope, creation.end_byte,
                                                           is_secure, 3)
        if p is not None and (p.type in {"return_statement", "arrow_expression_clause"}):
            return self._result_hardened(scope, path, is_secure, 3)
        return False

    # ------------------------------------------------------------------ pieces
    def _holder_hardened(self, var: str, path: str, scope, after: int, is_secure, depth: int) -> bool:
        """The object `var` gets a secure value for `path` (an unconditional write, or an unconditional call to a
        same-file helper that does it) before anything else touches the object: no call argument, return, store,
        capture or method call on it earlier. Writes to its other properties are configuration, not use."""
        src = self.src
        body = _body(scope) or scope
        exempt: set[int] = set()
        secure_at: list[int] = []
        for n in iter_nodes(body):
            if n.start_byte < after:
                continue
            if n.type == "assignment_expression":
                left = n.child_by_field_name("left")
                right = n.child_by_field_name("right")
                if left is None:
                    continue
                root, p = _root_and_path(left, src)
                if root == var:
                    r = left
                    while r.type == "member_access_expression" and r.child_by_field_name("expression") is not None:
                        r = r.child_by_field_name("expression")
                    exempt.add(r.id)
                    if right is not None and p == path and is_secure(right) and _unconditional(n, scope):
                        secure_at.append(n.end_byte)
            elif n.type == "invocation_expression" and depth > 0 and _unconditional(n, scope):
                for i, a in enumerate(call_arguments(n)):
                    inner = a
                    if a.type == "argument":
                        kids = [c for c in a.children if c.is_named]
                        inner = kids[-1] if kids else a
                    if inner.type == "identifier" and node_text(inner, src) == var and self._callee_hardens(
                            n, i, path, is_secure, depth - 1):
                        exempt.add(inner.id)
                        secure_at.append(n.end_byte)
        first_secure = min(secure_at) if secure_at else None
        uses = [n for n in iter_nodes(body) if n.type == "identifier" and n.start_byte >= after
                and node_text(n, src) == var and n.id not in exempt
                and not (n.parent is not None and n.parent.type == "variable_declarator"
                         and (n.parent.child_by_field_name("name") or n.parent.children[0]).id == n.id)]
        uses.sort(key=lambda n: n.start_byte)
        if first_secure is not None and (not uses or uses[0].start_byte >= first_secure):
            return True
        if uses and depth > 0:
            par = uses[0].parent
            returned = par is not None and par.type in {"return_statement", "arrow_expression_clause"}
            if returned and (first_secure is None or first_secure > uses[0].start_byte):
                return self._result_hardened(scope, path, is_secure, depth - 1)
        return False

    def _callee_hardens(self, inv, idx: int, path: str, is_secure, depth: int) -> bool:
        for m in self.t._local_callees(inv):
            if m.id in self._busy:
                continue
            ps = self.t._params(m)
            pn = ps[idx].child_by_field_name("name") if idx < len(ps) else None
            if pn is None:
                continue
            self._busy.add(m.id)
            try:
                if self._holder_hardened(node_text(pn, self.src), path, m, _body(m).start_byte if _body(m) is not None else 0,
                                         is_secure, depth):
                    return True
            finally:
                self._busy.discard(m.id)
        return False

    def _result_hardened(self, method, path: str, is_secure, depth: int) -> bool:
        """The object is the method's return value: every same-file call site must harden it, and there must be one."""
        if method.type not in {"method_declaration", "local_function_statement"} or depth < 0:
            return False
        sites = [inv for inv in iter_nodes(self.t.root) if inv.type == "invocation_expression"
                 and method in self.t._local_callees(inv)]
        if not sites:
            return False
        return all(self._site_hardened(s, path, is_secure, depth) for s in sites)

    def _site_hardened(self, site, path: str, is_secure, depth: int) -> bool:
        src = self.src
        p = site.parent
        if p is not None and p.type == "argument":
            call = p.parent.parent if p.parent is not None else None  # argument -> argument_list -> invocation
            if call is not None and call.type == "invocation_expression":
                idx = next((i for i, a in enumerate(call_arguments(call)) if a.start_byte <= site.start_byte and site.end_byte <= a.end_byte), None)
                if idx is not None:
                    if self._callee_hardens(call, idx, path, is_secure, depth - 1):
                        return True
                    return False
        scope = enclosing(site, METHODS)
        if scope is None:
            return False
        if p is not None and p.type == "equals_value_clause":
            decl = p.parent
            nm = decl.child_by_field_name("name") or next((c for c in decl.children if c.type == "identifier"), None) if decl is not None else None
            return nm is not None and self._holder_hardened(node_text(nm, src), path, scope, site.end_byte, is_secure, depth - 1)
        if p is not None and p.type in {"return_statement", "arrow_expression_clause"}:
            return self._result_hardened(scope, path, is_secure, depth - 1)
        return False
