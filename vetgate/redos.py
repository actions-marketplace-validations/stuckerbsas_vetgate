"""ReDoS pattern analysis shared by the C#, Node.js and PHP packs (rule REDOS).

A small hand-written regex parser (JS / .NET / PCRE syntax, no `re` execution, no dependencies) builds an AST of
the pattern and looks for two shapes that make a backtracking engine blow up:

- exponential: an unbounded-quantified group whose body has an inner unbounded item and where the end of one
  iteration can be re-read as the start of the next (`(a+)+`, `(\\w+\\s?)*`, `"(?:[^"\\\\]+|\\\\.)*"`), or
  alternatives that overlap and are repeated (`(a|a)*`, `(\\d|\\w)+`, `(\\s|\\n)*`);
- polynomial: two adjacent unbounded items over overlapping characters (`.*.*`, `\\s*\\s*`, `\\d+\\.?\\d+`).

Both need something after them that can fail (a required element or an end anchor): without it the engine accepts
early and never backtracks. Possessive quantifiers and atomic groups are treated as non-backtracking. Anything the
parser does not understand (conditionals, recursion, `\\Q..\\E`, class subtraction, huge patterns) returns None
("unknown"), never "vulnerable". Hard caps keep the analysis itself linear-ish: pattern length, nesting depth and
node count are limited.

Reference for what is worth detecting: CodeQL cs/redos, js/redos, js/polynomial-redos (MIT). The detector here is
written from scratch.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

MAX_PATTERN = 1500
MAX_DEPTH = 20
MAX_NODES = 800

_ALL = (1 << 131) - 1
_W_UNI, _S_UNI, _O_UNI = 1 << 128, 1 << 129, 1 << 130


def _mask(chars: str) -> int:
    m = 0
    for c in chars:
        o = ord(c)
        m |= (1 << o) if o < 128 else (_W_UNI if c.isalnum() else _S_UNI if c.isspace() else _O_UNI)
    return m


_DIGIT = _mask("0123456789")
_WORD = _mask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_") | _W_UNI
_SPACE = _mask(" \t\n\r\f\v") | _S_UNI
_NOT_NL = _ALL & ~(1 << 10)
_POSIX = {
    "alpha": _mask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"), "digit": _DIGIT,
    "alnum": _mask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"), "space": _SPACE,
    "upper": _mask("ABCDEFGHIJKLMNOPQRSTUVWXYZ"), "lower": _mask("abcdefghijklmnopqrstuvwxyz"),
    "punct": _mask("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~"), "word": _WORD, "xdigit": _mask("0123456789abcdefABCDEF"),
    "blank": _mask(" \t"),
}
_SIMPLE_ESC = {"n": "\n", "r": "\r", "t": "\t", "f": "\f", "v": "\v", "0": "\0", "a": "\a", "e": "\x1b"}


class _Unsupported(Exception):
    pass


class _N:
    """AST node. t: set | group | look | assert | backref."""
    __slots__ = ("t", "mask", "alts", "qmin", "qmax", "poss", "atomic", "end", "_nullable", "_first", "_last")

    def __init__(self, t, mask=0, alts=None, end=False, atomic=False):
        self.t, self.mask, self.alts, self.end, self.atomic = t, mask, alts or [], end, atomic
        self.qmin, self.qmax, self.poss = 1, 1, False
        self._nullable = self._first = self._last = None

    @property
    def unbounded(self) -> bool:
        return self.qmax is None

    def nullable(self) -> bool:
        if self._nullable is None:
            if self.qmin == 0 or self.t in {"assert", "look"}:
                self._nullable = True
            elif self.t == "group":
                self._nullable = any(_seq_nullable(s) for s in self.alts)
            else:
                self._nullable = False
        return self._nullable

    def first(self) -> int:
        if self._first is None:
            self._first = self.mask if self.t == "set" else _union_first(self.alts) if self.t == "group" else 0
        return self._first

    def last(self) -> int:
        if self._last is None:
            self._last = self.mask if self.t == "set" else _union_last(self.alts) if self.t == "group" else 0
        return self._last


def _seq_nullable(seq) -> bool:
    return all(i.nullable() for i in seq)


def _seq_first(seq) -> int:
    m = 0
    for i in seq:
        m |= i.first()
        if not i.nullable():
            break
    return m


def _seq_last(seq) -> int:
    m = 0
    for i in reversed(seq):
        m |= i.last()
        if not i.nullable():
            break
    return m


def _union_first(alts) -> int:
    m = 0
    for s in alts:
        m |= _seq_first(s)
    return m


def _union_last(alts) -> int:
    m = 0
    for s in alts:
        m |= _seq_last(s)
    return m


class _Parser:
    def __init__(self, pat: str, flavor: str, flags: str):
        self.p, self.i, self.flavor = pat, 0, flavor
        self.icase, self.dotall, self.extended = "i" in flags, "s" in flags, "x" in flags
        self.nodes = 0

    def fold(self, m_chars: str) -> int:
        m = _mask(m_chars)
        if self.icase:
            m |= _mask(m_chars.swapcase())
        return m

    def peek(self, k=0) -> str:
        j = self.i + k
        return self.p[j] if j < len(self.p) else ""

    def parse(self):
        alts = self.parse_alts(0)
        if self.i != len(self.p):
            raise _Unsupported("unbalanced")
        return alts

    def parse_alts(self, depth: int):
        if depth > MAX_DEPTH:
            raise _Unsupported("deep")
        alts = [self.parse_seq(depth)]
        while self.peek() == "|":
            self.i += 1
            alts.append(self.parse_seq(depth))
        return alts

    def parse_seq(self, depth: int):
        seq = []
        while self.i < len(self.p) and self.peek() not in {"|", ")"}:
            if self.extended and self.peek().isspace():
                self.i += 1
                continue
            if self.extended and self.peek() == "#":
                while self.i < len(self.p) and self.peek() != "\n":
                    self.i += 1
                continue
            node = self.parse_atom(depth)
            if node is None:
                continue
            self.quantifier(node)
            self.nodes += 1
            if self.nodes > MAX_NODES:
                raise _Unsupported("big")
            seq.append(node)
        return seq

    def quantifier(self, node: _N):
        c = self.peek()
        lo, hi = None, None
        if c == "*":
            lo, hi = 0, None
        elif c == "+":
            lo, hi = 1, None
        elif c == "?":
            lo, hi = 0, 1
        elif c == "{":
            m = re.compile(r"\{(\d*)(?:(,)(\d*))?\}").match(self.p, self.i)
            if not m or m.group(1) == "":
                return  # `{` is a literal here
            lo = int(m.group(1) or 0)
            hi = (int(m.group(3)) if m.group(3) else None) if m.group(2) else lo
            self.i = m.end() - 1
        else:
            return
        self.i += 1
        if node.t in {"assert"}:
            raise _Unsupported("quantified assertion")
        node.qmin, node.qmax = lo, hi
        if self.peek() == "?":
            self.i += 1
        elif self.peek() == "+":
            if self.flavor != "pcre":
                raise _Unsupported("possessive")
            self.i += 1
            node.poss = True
        elif self.peek() in {"*"}:
            raise _Unsupported("double quantifier")

    def parse_atom(self, depth: int):
        c = self.peek()
        if c == "(":
            return self.parse_group(depth)
        if c == "[":
            return self.parse_class()
        if c == "\\":
            return self.parse_escape()
        self.i += 1
        if c == ".":
            return _N("set", _ALL if self.dotall else _NOT_NL)
        if c == "^":
            return _N("assert")
        if c == "$":
            return _N("assert", end=True)
        return _N("set", self.fold(c))

    def parse_group(self, depth: int):
        self.i += 1
        kind, atomic = "cap", False
        if self.peek() == "?":
            rest = self.p[self.i + 1:self.i + 4]
            if rest.startswith("#"):
                end = self.p.find(")", self.i)
                if end < 0:
                    raise _Unsupported("comment")
                self.i = end + 1
                return None
            if rest.startswith(":"):
                kind, self.i = "non", self.i + 2
            elif rest.startswith(">"):
                kind, atomic, self.i = "non", True, self.i + 2
            elif rest.startswith(("=", "!")):
                kind, self.i = "look", self.i + 2
            elif rest.startswith(("<=", "<!")):
                kind, self.i = "look", self.i + 3
            elif rest.startswith("<") or rest.startswith("P<") or rest.startswith("'"):
                end = self.p.find(">" if "<" in rest[:2] else "'", self.i + 3)
                if end < 0:
                    raise _Unsupported("named")
                self.i = end + 1
            else:
                m = re.compile(r"\?([a-zA-Z\-]*)([:)])").match(self.p, self.i)
                if not m:
                    raise _Unsupported("group")  # conditionals, recursion, branch reset...
                if m.group(2) == ")":  # inline flags for the rest of the pattern
                    self.icase = self.icase or "i" in m.group(1).split("-")[0]
                    self.dotall = self.dotall or "s" in m.group(1).split("-")[0]
                    self.extended = self.extended or "x" in m.group(1).split("-")[0]
                    self.i = m.end()
                    return None
                kind, self.i = "non", m.end()
        else:
            self.i += 0
        alts = self.parse_alts(depth + 1)
        if self.peek() != ")":
            raise _Unsupported("unbalanced")
        self.i += 1
        return _N("look" if kind == "look" else "group", alts=alts, atomic=atomic)

    def parse_escape(self) -> _N:
        self.i += 1
        c = self.peek()
        self.i += 1
        if c == "":
            raise _Unsupported("trailing backslash")
        if c == "d":
            return _N("set", _DIGIT)
        if c == "D":
            return _N("set", _ALL & ~_DIGIT)
        if c == "w":
            return _N("set", _WORD)
        if c == "W":
            return _N("set", _ALL & ~_WORD)
        if c == "s":
            return _N("set", _SPACE)
        if c == "S":
            return _N("set", _ALL & ~_SPACE)
        if c in {"h", "H"} and self.flavor == "pcre":
            return _N("set", _mask(" \t") if c == "h" else _ALL & ~_mask(" \t"))
        if c in {"R"} and self.flavor == "pcre":
            return _N("set", _mask("\r\n"))
        if c in {"b", "B", "A", "G"}:
            return _N("assert")
        if c in {"z", "Z"}:
            return _N("assert", end=True)
        if c in {"p", "P"}:
            return _N("set", self.unicode_prop(c == "P"))
        if c == "k" or (c.isdigit() and c != "0"):
            if c == "k":
                end = self.p.find({"<": ">", "{": "}", "'": "'"}.get(self.peek(), ">"), self.i)
                self.i = end + 1 if end >= 0 else len(self.p)
            else:
                while self.peek().isdigit():
                    self.i += 1
            return _N("backref")
        if c in {"Q", "E", "X", "C", "K", "g"}:
            raise _Unsupported("escape")
        return _N("set", self.fold(self.simple_escape(c)))

    def simple_escape(self, c: str) -> str:
        if c in _SIMPLE_ESC:
            return _SIMPLE_ESC[c]
        if c == "x":
            m = re.compile(r"\{([0-9a-fA-F]+)\}|([0-9a-fA-F]{1,2})").match(self.p, self.i)
            if m:
                self.i = m.end()
                return chr(int(m.group(1) or m.group(2), 16) % 0x110000)
            return "x"
        if c == "u":
            m = re.compile(r"\{([0-9a-fA-F]+)\}|([0-9a-fA-F]{4})").match(self.p, self.i)
            if m:
                self.i = m.end()
                return chr(int(m.group(1) or m.group(2), 16) % 0x110000)
            return "u"
        if c == "c":
            ch = self.peek()
            self.i += 1
            return chr(ord(ch.upper()) ^ 64) if ch else "c"
        return c

    def unicode_prop(self, negate: bool) -> int:
        name = ""
        if self.peek() == "{":
            end = self.p.find("}", self.i)
            if end < 0:
                raise _Unsupported("prop")
            name, self.i = self.p[self.i + 1:end], end + 1
        else:
            name, self.i = self.peek(), self.i + 1
        neg = negate or name.startswith("^")
        name = name.lstrip("^")
        base = name.split("=")[-1].split("_")[0]
        if base in {"Letter", "Alphabetic", "Alpha", "IsLetter"} or re.fullmatch(r"L[ulmotC&]?", base):
            m = _mask("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") | _W_UNI
        elif base in {"N", "Nd", "Number"}:
            m = _DIGIT
        elif base in {"Z", "Zs", "Space", "White"}:
            m = _SPACE
        else:
            return 0  # unknown property: empty set never overlaps, so it never triggers a finding
        return (_ALL & ~m) if neg else m

    def parse_class(self) -> _N:
        self.i += 1
        neg = False
        if self.peek() == "^":
            neg, self.i = True, self.i + 1
        m, first = 0, True
        while True:
            c = self.peek()
            if c == "":
                raise _Unsupported("unterminated class")
            if c == "]" and not (first and self.flavor in {"pcre", "net"}):
                self.i += 1
                break
            first = False
            if c == "[":
                if self.peek(1) == ":":
                    end = self.p.find(":]", self.i)
                    name = self.p[self.i + 2:end] if end > 0 else ""
                    if end > 0 and name.lstrip("^") in _POSIX:
                        pm = _POSIX[name.lstrip("^")]
                        m |= (_ALL & ~pm) if name.startswith("^") else pm
                        self.i = end + 2
                        continue
                if self.flavor in {"js", "net"} or self.peek(1) in {"=", "."}:
                    raise _Unsupported("nested class")
            if c == "-" and self.peek(1) == "[":
                raise _Unsupported("class subtraction")
            lo = self.class_atom()
            if isinstance(lo, int):
                m |= lo
                continue
            if self.peek() == "-" and self.peek(1) not in {"]", ""}:
                self.i += 1
                hi = self.class_atom()
                if isinstance(hi, int):
                    m |= self.fold(lo) | self.fold("-") | hi
                    continue
                a, b = ord(lo), ord(hi)
                if a > b:
                    raise _Unsupported("range")
                for o in range(a, min(b, 127) + 1):
                    m |= 1 << o
                if self.icase:
                    m |= _mask("".join(chr(o) for o in range(a, min(b, 127) + 1)).swapcase())
                if b > 127:
                    m |= _W_UNI | _S_UNI | _O_UNI if b > 0x10000 else _W_UNI | _O_UNI
            else:
                m |= self.fold(lo)
        return _N("set", (_ALL & ~m) if neg else m)

    def class_atom(self):
        c = self.peek()
        self.i += 1
        if c != "\\":
            return c
        e = self.peek()
        self.i += 1
        if e == "d":
            return _DIGIT
        if e == "D":
            return _ALL & ~_DIGIT
        if e == "w":
            return _WORD
        if e == "W":
            return _ALL & ~_WORD
        if e == "s":
            return _SPACE
        if e == "S":
            return _ALL & ~_SPACE
        if e in {"p", "P"}:
            return self.unicode_prop(e == "P")
        if e == "b":
            return "\b"
        if e == "":
            raise _Unsupported("escape")
        return self.simple_escape(e)


def _overlap(a: int, b: int) -> bool:
    return bool(a & b)


def _pure_class(alt) -> int | None:
    """Mask when every item of the alternative is a plain set of the same characters (`a`, `aa`, `a+`)."""
    if not alt or any(i.t != "set" for i in alt):
        return None
    m = alt[0].mask
    return m if all(i.mask == m for i in alt) else None


def _subtree_unbounded(alts) -> bool:
    for s in alts:
        for i in s:
            if (i.unbounded and not i.poss) or (i.t == "group" and not i.atomic and _subtree_unbounded(i.alts)):
                return True
    return False


def _needs_tail(seq, idx: int) -> bool:
    """Something after position idx in this sequence can fail to match (so the engine may have to backtrack)."""
    for j in seq[idx + 1:]:
        if j.t == "look" or (j.t == "assert" and j.end) or not j.nullable():
            return True
    return False


@dataclass
class Analysis:
    kind: str | None        # "exponential" | "polynomial" | None
    detail: str             # short human description of the offending part
    unbounded: int          # number of unbounded quantifiers (backtracking potential)
    quantified_group: bool  # some group carries a quantifier
    backtracks: bool = True


def _walk(alts, tail_fail: bool, found: list):
    for seq in alts:
        for idx, item in enumerate(seq):
            fail_after = tail_fail or _needs_tail(seq, idx)
            if item.t == "group":
                if item.unbounded and not item.poss and not item.atomic and fail_after:
                    why = _group_issue(item)
                    if why:
                        found.append(("exponential", why))
                _walk(item.alts, fail_after, found)
            elif item.t == "look":
                _walk(item.alts, False, found)
            elif item.t == "set" and item.unbounded and not item.poss and fail_after:
                for k in range(idx + 1, len(seq)):
                    nxt = seq[k]
                    if nxt.t == "set" and nxt.unbounded and not nxt.poss:
                        if _overlap(item.mask, nxt.mask) and (tail_fail or _needs_tail(seq, k)):
                            found.append(("polynomial", "adjacent repeats over overlapping characters"))
                        break
                    if nxt.t == "set" and nxt.qmin == 0 and nxt.qmax == 1:
                        continue
                    break


def _leading_repeat(seq, found: list):
    """Unanchored alternative that starts with an unbounded repeat (optionally after a run of the same characters)
    and needs something after it (`/\\s+$/`, `/ *, */`, `/.*\\./`, `/aa*$/`): when the tail fails, the engine retries
    from every start position and rescans the repeat each time, quadratic in the input length."""
    prefix = 0
    for idx, item in enumerate(seq):
        if item.t != "set":
            return  # ^, \\b, lookarounds, groups: anchored or not this simple shape
        if item.unbounded and not item.poss:
            if (prefix == 0 or prefix & item.mask == prefix) and _needs_tail(seq, idx):
                found.append(("polynomial", "unanchored leading repeat: every start position rescans the input"))
            return
        if item.qmin == 0:
            return
        prefix |= item.mask


def _trailing_unbounded(alts) -> int:
    """Characters of the unbounded items that can end one repetition of a group body (only nullable items follow)."""
    m = 0
    for seq in alts:
        for item in reversed(seq):
            if item.t == "set" and item.unbounded and not item.poss:
                m |= item.mask
            elif item.t == "group" and not item.atomic:
                if item.unbounded and not item.poss:
                    m |= item.first() | item.last()
                m |= _trailing_unbounded(item.alts)
            if not item.nullable():
                break
    return m


def _group_issue(g: _N) -> str | None:
    alts = g.alts
    if _overlap(_trailing_unbounded(alts), _union_first(alts)):
        return "nested quantifier: the end of one repetition can be re-read as the start of the next"
    if len(alts) > 1:
        sigs = []
        for a in alts:
            sigs.append(tuple((i.t, i.mask, i.qmin, i.qmax) for i in a))
        if len(set(sigs)) < len(sigs):
            return "repeated alternation with identical branches"
        pure = [_pure_class(a) for a in alts]
        for x in range(len(alts)):
            for y in range(x + 1, len(alts)):
                if pure[x] is not None and pure[y] is not None and _overlap(pure[x], pure[y]):
                    return "repeated alternation whose branches match the same characters"
    return None


def _stats(alts, acc: list):
    for s in alts:
        for i in s:
            if i.unbounded:
                acc[0] += 1
                if i.t == "group":
                    acc[1] = True
            elif i.t == "group" and (i.qmax is None or i.qmax > 1):
                acc[1] = True
            if i.t in {"group", "look"}:
                _stats(i.alts, acc)


def analyze(pattern: str, flavor: str = "js", flags: str = "") -> Analysis | None:
    """Analyse a regex source. flavor: js | net | pcre. Returns None when the pattern is unknown/too big."""
    if not pattern or len(pattern) > MAX_PATTERN:
        return None
    try:
        alts = _Parser(pattern, flavor, flags).parse()
        found: list = []
        _walk(alts, False, found)
        if not found and "y" not in flags:
            for seq in alts:
                _leading_repeat(seq, found)
    except (_Unsupported, RecursionError, IndexError, ValueError, OverflowError):
        return None
    acc = [0, False]
    _stats(alts, acc)
    kind = "exponential" if any(k == "exponential" for k, _ in found) else ("polynomial" if found else None)
    detail = next((d for k, d in found if k == kind), "") if kind else ""
    return Analysis(kind, detail, acc[0], acc[1])


def split_php_pattern(raw: str) -> tuple[str, str] | None:
    """PHP preg pattern `/body/flags` (any delimiter, bracket pairs included) -> (body, flags)."""
    raw = raw.lstrip()
    if len(raw) < 2 or raw[0].isalnum() or raw[0] in {"\\", " "}:
        return None
    close = {"(": ")", "[": "]", "{": "}", "<": ">"}.get(raw[0], raw[0])
    end = raw.rfind(close)
    if end <= 0:
        return None
    flags = raw[end + 1:]
    if not re.fullmatch(r"[a-zA-Z\s]*", flags):
        return None
    return raw[1:end], flags.strip()


# ----------------------------------------------------------------------------------------------------------
# Verdict shared by the language packs
# ----------------------------------------------------------------------------------------------------------

def verdict(a: Analysis | None, subject: str, mitigated: bool = False) -> str | None:
    """Severity for a vulnerable pattern, or None to stay silent.

    subject: "tainted" (request data, proven by the taint engine), "param" (a parameter of the enclosing function:
    the caller is unknown) or "other" (constants, locals, fields: never reported).
    mitigated: a match timeout is set on the engine (C#).
    """
    if a is None or a.kind is None or subject == "other":
        return None
    if subject == "tainted":
        if a.kind == "exponential":
            return "low" if mitigated else "medium"
        return None if mitigated else "low"
    return "low" if a.kind == "exponential" and not mitigated else None


def fields(a: Analysis, subject: str, origin: str, sink: str, mitigated: bool = False) -> dict:
    """source/guard/sink/reason for make_finding."""
    lead = ("request data" if subject == "tainted" else "a function parameter (caller unknown)")
    shape = "exponential (nested/overlapping repetition)" if a.kind == "exponential" else "quadratic (adjacent repeats)"
    return {
        "source": origin,
        "guard": f"regex with {shape} backtracking{' and a match timeout' if mitigated else ''}, matched against "
                 f"{lead}" + ("" if mitigated else ", no timeout / non-backtracking engine"),
        "sink": sink,
        "reason": (f"{a.detail}. A crafted string makes the engine take {'exponential' if a.kind == 'exponential' else 'quadratic'} "
                   "time and pins a CPU core (ReDoS). Rewrite the pattern without nested or overlapping quantifiers, "
                   "cap the input length, or use a linear-time engine / match timeout."),
    }
