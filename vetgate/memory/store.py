"""Item model + JSONL store. One line per item; sessions already distilled are tracked in sessions.jsonl."""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path

from .util import jacc, sha, words

TYPES = ("fact", "decision", "rule", "preference", "task")
STATUSES = ("proposed", "confirmed", "rejected")
NEG = {"no", "nunca", "not", "never", "sin", "ni", "jamas", "jamás", "evitar", "dont", "don't", "cannot", "without"}
NUM = re.compile(r"\b\d+(?:\.\d+)*\b")


@dataclass
class Item:
    type: str
    text: str
    id: str = ""
    key: str = ""                      # same key + different text => variant (agree) or contradiction
    status: str = "proposed"           # proposed | confirmed | rejected
    ev: str = ""                       # evidence for confirmed: user | code | tool
    origin: dict = field(default_factory=dict)   # {s: session, t: ts, who: user|harness|model|tool, src: det|llm}
    anchors: list = field(default_factory=list)  # {f, h, l?:[a,b], lh?, first?, sym?} or {commit}
    lits: list = field(default_factory=list)     # literals from the claim (informational; only per-anchor literals can verify)
    tags: list = field(default_factory=list)     # touched | approval: low-value kinds, loaded only when relevant to --for
    root: str = ""
    why: str = ""
    seen: int = 1
    first: str = ""
    last: str = ""
    ttl: int = 0                       # days; 0 = no time expiry
    vol: bool = False                  # volatile (counts, versions, rollout state)
    conflicts: list = field(default_factory=list)
    stale: str = ""                    # reason when not loadable (expired, anchor changed, ...)
    via: str = "det"                   # det | llm

    def finalize(self):
        self.text = " ".join(self.text.split())
        self.key = self.key or self.text.lower()
        self.id = self.id or sha(self.type + "\0" + self.key, 8)
        return self


def _has_neg(text: str) -> bool:
    return bool(set(re.findall(r"[a-záéíóú']+", text.lower())) & NEG)


def contradicts(a: Item, b: Item) -> bool:
    """Same topic (token overlap), opposite polarity or different numbers. Conservative: flagged, never auto-resolved."""
    if a.id == b.id or a.type != b.type or a.type in ("task",):
        return False
    for x in (a, b):                       # only claims can contradict; commands, edits and Q&A locations are observations
        if x.origin.get("who") == "tool" or x.key.startswith(("nav:", "gotcha:")):
            return False
    wa, wb = words(a.text), words(b.text)
    j = jacc(wa, wb)
    if j < 0.4 or len(wa & wb) < 3:
        return False
    if _has_neg(a.text) != _has_neg(b.text):
        return True
    na, nb = set(NUM.findall(a.text)), set(NUM.findall(b.text))
    return bool(na and nb and na != nb and j >= 0.5)


class Store:
    def __init__(self, d):
        self.dir = Path(d)
        self.items_path = self.dir / "items.jsonl"
        self.sess_path = self.dir / "sessions.jsonl"
        self.items: dict[str, Item] = {}
        self.sessions: dict[str, dict] = {}
        self.meta: dict = {}
        if self.items_path.exists():
            for ln in self.items_path.read_text(encoding="utf-8").splitlines():
                if ln.strip():
                    d_ = json.loads(ln)
                    if d_.get("_meta"):
                        self.meta = d_
                        continue
                    it = Item(**d_)
                    self.items[it.id] = it
        if self.sess_path.exists():
            for ln in self.sess_path.read_text(encoding="utf-8").splitlines():
                if ln.strip():
                    d_ = json.loads(ln)
                    self.sessions[d_["session"]] = d_

    def save(self):
        self.dir.mkdir(parents=True, exist_ok=True)
        with self.items_path.open("w", encoding="utf-8", newline="\n") as f:
            f.write(json.dumps({"_meta": True, **self.meta}, ensure_ascii=False) + "\n")
            for it in sorted(self.items.values(), key=lambda i: (i.type, i.id)):
                f.write(json.dumps(asdict(it), ensure_ascii=False, separators=(",", ":")) + "\n")
        with self.sess_path.open("w", encoding="utf-8", newline="\n") as f:
            for s in self.sessions.values():
                f.write(json.dumps(s, ensure_ascii=False) + "\n")

    def add(self, new: Item) -> str:
        """Merge `new`. Returns 'new' | 'merged' | 'variant'. Flags contradictions on both sides."""
        new.finalize()
        old = self.items.get(new.id)
        if old and old.text != new.text:               # same key, different wording/answer
            fo, fn = {a.get("f") for a in old.anchors}, {a.get("f") for a in new.anchors}
            if not (fo and fn) or jacc(fo, fn) >= 0.6:   # same files (or nothing to compare): corroboration, keep the newer
                old.seen += 1
                if new.last > old.last:
                    old.text, old.anchors, old.last = new.text, new.anchors or old.anchors, new.last
                return "variant"
            new.id = sha(new.type + "\0" + new.key + "\0" + new.text, 8)
            old = self.items.get(new.id)
        if old:
            old.seen += new.seen
            old.last = max(old.last, new.last)
            old.first = min(old.first or new.first, new.first) if new.first else old.first
            if new.status == "confirmed" and old.status == "proposed":
                old.status, old.ev = "confirmed", new.ev
                old.origin = new.origin or old.origin
            if len(new.anchors) > len(old.anchors):
                old.anchors = new.anchors
            return "merged"
        for o in self.items.values():
            if o.status != "rejected" and (contradicts(new, o) or (o.key == new.key and o.type == new.type and o.id != new.id)):
                new.conflicts.append(o.id)
                o.conflicts.append(new.id)
        self.items[new.id] = new
        return "new"

    def get(self, ref: str) -> Item:
        c = [i for i in self.items if i == ref or i.startswith(ref)]
        if len(c) != 1:
            raise KeyError(f"item id '{ref}' {'ambiguous' if c else 'not found'}")
        return self.items[c[0]]
