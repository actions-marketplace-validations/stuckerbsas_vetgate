"""Structural check of option arrays: does the options value that reaches a call carry the hardening setting?

Used to suppress `unserialize($x, $opts)` (allowed_classes) and `[CURLOPT_SSL_VERIFYPEER => false]` findings only
when the AST of the same scope shows the safe value is what the options variable ends up holding. Text that merely
mentions the key (comments, strings, other variables) never suppresses anything.
"""
from .common import FUNCTION_LIKE, call_args, call_name, node_text, string_value

SAFE, UNSAFE, ABSENT, UNKNOWN = "safe", "unsafe", "absent", "unknown"
MERGERS = {"array_merge", "array_replace", "array_merge_recursive", "array_replace_recursive"}
BRANCHES = {"if_statement", "else_clause", "else_if_clause", "for_statement", "foreach_statement", "while_statement",
            "do_statement", "switch_statement", "try_statement", "catch_clause", "match_expression",
            "conditional_expression"}


def allowed_classes_value(n, src) -> str:
    t = node_text(n, src).strip().lower()
    if t == "false" or n.type == "array_creation_expression":
        return SAFE
    return UNSAFE if t == "true" else UNKNOWN


def tls_value(n, src) -> str:
    t = node_text(n, src).strip().lower()
    if t == "true" or (t.isdigit() and int(t) >= 1):
        return SAFE
    return UNSAFE if t in {"false", "0", "null"} else UNKNOWN


class OptFlow:
    def __init__(self, src, key: str, judge):
        self.src, self.key, self.judge = src, key, judge

    # ------------------------------------------------------------------ helpers
    def scope_of(self, n):
        p = n.parent
        while p is not None and p.type not in FUNCTION_LIKE and p.type != "program":
            p = p.parent
        return p

    def walk(self, scope):
        """Nodes of the scope in source order, without descending into nested functions."""
        out, stack = [], list(reversed(scope.children))
        while stack:
            n = stack.pop()
            out.append(n)
            if n.type in FUNCTION_LIKE:
                continue
            stack.extend(reversed(n.children))
        return out

    def conditional(self, n, scope) -> bool:
        p = n.parent
        while p is not None and p.id != scope.id:
            if p.type in BRANCHES:
                return True
            p = p.parent
        return False

    def key_of(self, idx):
        if idx is None:
            return None
        if idx.type == "name":
            return node_text(idx, self.src)
        return string_value(idx, self.src)

    def lit_state(self, arr) -> str:
        state = ABSENT
        for el in arr.named_children:
            kids = el.named_children
            if el.type == "array_element_initializer" and len(kids) == 2 and self.key_of(kids[0]) == self.key:
                state = self.judge(kids[1], self.src)
            elif el.type == "variadic_unpacking":
                state = UNKNOWN
        return state

    def expr_state(self, n, scope, pos) -> str:
        t = n.type
        if t == "array_creation_expression":
            return self.lit_state(n)
        if t == "parenthesized_expression" and n.named_children:
            return self.expr_state(n.named_children[0], scope, pos)
        if t in {"variable_name", "member_access_expression"}:
            return self.var_state(node_text(n, self.src), scope, pos)
        if t == "function_call_expression" and call_name(n, self.src)[1] in MERGERS:
            state = ABSENT
            for a in call_args(n):
                s = self.expr_state(a, scope, pos)
                if s != ABSENT:
                    state = s
            return state
        if t == "binary_expression" and any(c.type == "+" for c in n.children) and len(n.named_children) == 2:
            left = self.expr_state(n.named_children[0], scope, pos)
            return left if left != ABSENT else self.expr_state(n.named_children[1], scope, pos)
        return UNKNOWN

    # ------------------------------------------------------------------ state of one variable
    def events(self, var: str, scope, pos):
        for n in self.walk(scope):
            if n.type != "assignment_expression" or n.start_byte >= pos:
                continue
            left, right = n.child_by_field_name("left"), n.child_by_field_name("right")
            if left is None or right is None:
                continue
            if node_text(left, self.src) == var:
                yield n, "whole", right
            elif left.type == "subscript_expression" and left.named_children and \
                    node_text(left.named_children[0], self.src) == var:
                idx = left.named_children[1] if len(left.named_children) > 1 else None
                k = self.key_of(idx)
                if k == self.key:
                    yield n, "key", right
                elif idx is not None and k is None:
                    yield n, "dynamic", right

    def disturbed(self, var: str, scope, pos, after: int = 0) -> bool:
        """Between `after` and `pos` the variable is captured by a nested function, passed to a call (possibly by
        reference), aliased by reference, destructured into, or bound by a foreach: its value is not provable."""
        for n in self.walk(scope):
            if n.start_byte >= pos:
                break
            if n.type in FUNCTION_LIKE and n.start_byte < pos:
                # a closure / arrow function that mentions the variable: by-value copy taken earlier, or a reference
                if any(x.type == "variable_name" and node_text(x, self.src) == var for x in self._all(n)):
                    return True
                continue
            if n.type == "variable_name" and n.start_byte >= after and node_text(n, self.src) == var:
                if self._by_other_means(n):
                    return True
        return False

    def _all(self, n):
        stack = [n]
        while stack:
            x = stack.pop()
            yield x
            stack.extend(x.children)

    def _by_other_means(self, n) -> bool:
        p = n.parent
        while p is not None and p.type in {"subscript_expression", "member_access_expression"}:
            p = p.parent  # `$opts['k']` is still the options variable
        if p is None:
            return False
        if p.type == "by_ref" or p.type == "reference_assignment_expression":
            return True
        if p.type == "argument":
            call = p.parent.parent if p.parent is not None else None
            if call is not None and call.type == "function_call_expression" and call_name(call, self.src)[1] in MERGERS:
                return False
            return True  # any other call could take it by reference
        if p.type in {"array_element_initializer", "list_literal", "array_creation_expression"}:
            q = p
            while q is not None and q.type in {"array_element_initializer", "list_literal", "array_creation_expression"}:
                q = q.parent
            if q is not None and q.type == "assignment_expression":
                left = q.child_by_field_name("left")
                return left is not None and left.start_byte <= n.start_byte < left.end_byte
            if q is not None and q.type == "foreach_statement":
                return True
        if p.type == "assignment_expression":
            right = p.child_by_field_name("right")
            if right is not None and right.id == n.id and any(c.type == "&" for c in p.children):
                return True
        if p.type in {"foreach_statement", "pair"}:
            return True
        return False

    def var_state(self, var: str, scope, pos) -> str:
        if self.disturbed(var, scope, pos):
            return UNKNOWN
        state = ABSENT
        for n, kind, right in self.events(var, scope, pos):
            cond = self.conditional(n, scope)
            if kind == "whole":
                new = self.expr_state(right, scope, n.start_byte)
            elif kind == "key":
                new = self.judge(right, self.src)
            else:
                new = UNKNOWN
            if cond and new == SAFE:
                continue  # a branch that may not run does not make the value safe
            if cond and new == ABSENT:
                new = UNKNOWN
            state = new
        return state

    def _prop_closed(self, prop: str, cls) -> bool:
        """The property cannot be written from outside the class methods we read: private, or readonly / promoted and
        never assigned elsewhere in the file."""
        name = prop.split("->", 1)[1] if "->" in prop else prop
        decl_mods, promoted = None, False
        for n in self._all(cls):
            if n.type == "property_declaration" and any(
                    node_text(x.child_by_field_name("name"), self.src).lstrip("$") == name
                    for x in n.named_children if x.type == "property_element" and x.child_by_field_name("name")):
                decl_mods = {c.type for c in n.named_children if "modifier" in c.type}
                decl_mods |= {node_text(c, self.src) for c in n.named_children if "modifier" in c.type}
            elif n.type == "property_promotion_parameter" and \
                    node_text(n.child_by_field_name("name"), self.src).lstrip("$") == name:
                decl_mods = {node_text(c, self.src) for c in n.named_children if "modifier" in c.type}
                promoted = True
        if decl_mods is None:
            return False
        if "private" in decl_mods:
            return True
        if "readonly" in decl_mods or promoted and "readonly" in decl_mods:
            for n in self._all(self.root_of(cls)):
                if n.type == "assignment_expression":
                    left = n.child_by_field_name("left")
                    if left is not None and left.type == "member_access_expression" and \
                            node_text(left.child_by_field_name("name"), self.src) == name:
                        owner = n.parent
                        while owner is not None and owner.type not in {"class_declaration", "trait_declaration"}:
                            owner = owner.parent
                        if owner is None or owner.id != cls.id:
                            return False
            return True
        return False

    def root_of(self, n):
        while n.parent is not None:
            n = n.parent
        return n

    def prop_state(self, prop: str, cls) -> str:
        """`$this->x`: every write in the class; safe only if none of them leaves the key unset or unsafe."""
        if not self._prop_closed(prop, cls):
            return UNKNOWN
        seen_safe, bad = False, False
        for scope in [c for c in self.walk(cls) if c.type == "method_declaration"]:
            for n, kind, right in self.events(prop, scope, 1 << 60):
                if kind == "whole":
                    s = self.expr_state(right, scope, n.start_byte)
                elif kind == "key":
                    s = self.judge(right, self.src)
                else:
                    s = UNKNOWN
                if self.conditional(n, scope):
                    if s != SAFE:
                        bad = True
                    continue
                if s == SAFE:
                    seen_safe = True
                else:
                    bad = True
        return SAFE if seen_safe and not bad else UNKNOWN

    # ------------------------------------------------------------------ entry points
    def argument_is_safe(self, arg) -> bool:
        """The options argument of a call: literal, local variable or `$this->property`."""
        if arg.type == "array_creation_expression":
            return self.lit_state(arg) == SAFE
        scope = self.scope_of(arg)
        text = node_text(arg, self.src)
        if arg.type == "member_access_expression" and text.startswith("$this->"):
            cls = arg.parent
            while cls is not None and cls.type not in {"class_declaration", "trait_declaration"}:
                cls = cls.parent
            return cls is not None and self.prop_state(text, cls) == SAFE
        if arg.type == "variable_name" and scope is not None:
            return self.var_state(text, scope, arg.start_byte) == SAFE
        return False

    def literal_is_hardened_later(self, arr) -> bool:
        """`$v = [KEY => unsafe]`: every later use of $v (directly or merged into another array) carries the safe value."""
        asg = arr.parent
        if asg is None or asg.type != "assignment_expression":
            return False
        left = asg.child_by_field_name("left")
        if left is None or left.type != "variable_name":
            return False
        var, scope = node_text(left, self.src), self.scope_of(asg)
        if scope is None:
            return False
        uses = 0
        for n in self.walk(scope):
            if n.type in FUNCTION_LIKE and n.start_byte >= asg.end_byte and \
                    any(x.type == "variable_name" and node_text(x, self.src) == var for x in self._all(n)):
                return False  # used inside a closure / arrow function: not provably the hardened value
            if n.type != "variable_name" or n.start_byte < asg.end_byte or node_text(n, self.src) != var:
                continue
            if self._is_write_target(n):
                continue
            top = n
            while top.parent is not None:
                p = top.parent
                if p.type == "parenthesized_expression":
                    top = p
                elif p.type == "argument" and p.parent is not None and p.parent.parent is not None and \
                        p.parent.parent.type == "function_call_expression" and \
                        call_name(p.parent.parent, self.src)[1] in MERGERS:
                    top = p.parent.parent
                elif p.type == "binary_expression" and any(c.type == "+" for c in p.children):
                    top = p
                else:
                    break
            uses += 1
            if top.id == n.id:
                if self.var_state(var, scope, n.start_byte) != SAFE:
                    return False
            elif self.expr_state(top, scope, top.start_byte) != SAFE:
                return False
        return uses > 0

    def _is_write_target(self, n) -> bool:
        p, child = n.parent, n
        while p is not None:
            if p.type == "assignment_expression":
                left = p.child_by_field_name("left")
                return left is not None and left.id == child.id
            if p.type not in {"subscript_expression", "member_access_expression"}:
                return False
            child, p = p, p.parent
        return False
