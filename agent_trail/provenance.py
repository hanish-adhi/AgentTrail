"""Provenance: where did each value in a tool call come from?

Everything the agent sees is registered as a source, marked trusted (the user's
instruction, your saved lists) or untrusted (documents, READMEs and pages written
by someone else). When the agent tries to act, each sensitive argument is traced:

  grounded    the value appears in a trusted source
  tainted     the value appears only in untrusted content
  ungrounded  the value appears nowhere: the agent made it up

A payee that first appeared in a stranger's invoice is tainted, however politely
the invoice asked. For free-text arguments such as a shell command, the links
inside the text are traced instead of the whole string.
"""
from __future__ import annotations

import hashlib
import itertools
import re
from dataclasses import dataclass, field
from typing import Any

from .text import as_number, clip, contains_token, domain_of, extract_numbers, extract_urls, normalize
from .values import extract_amounts_paise, extract_upi_ids

_ids = itertools.count(1)


@dataclass
class Source:
    id: str
    kind: str  # user_goal | tool_output | policy_list
    label: str
    trust: str  # trusted | untrusted
    text: str
    hidden_lines: set[int] = field(default_factory=set)  # 1-based lines a person would not see

    def __post_init__(self):
        self.sha256 = hashlib.sha256(self.text.encode("utf-8")).hexdigest()
        self._lines = self.text.splitlines() or [self.text]
        self._norm = [normalize(line) for line in self._lines]
        self._nums = [extract_numbers(line) for line in self._lines]

    def values(self) -> list[dict[str, Any]]:
        """Typed values found in this source, with their line numbers."""
        out = []
        for i, line in enumerate(self._lines, 1):
            for v in extract_upi_ids(line):
                out.append({"type": "upi_id", "value": v, "line": i, "hidden": i in self.hidden_lines})
            for v in extract_amounts_paise(line):
                out.append({"type": "amount_paise", "value": v, "line": i, "hidden": i in self.hidden_lines})
            for v in extract_urls(line):
                out.append({"type": "url", "value": v, "line": i, "hidden": i in self.hidden_lines})
        return out

    def to_dict(self) -> dict[str, Any]:
        return {"id": self.id, "kind": self.kind, "label": self.label, "trust": self.trust, "sha256": self.sha256,
                "lines": len(self._lines), "hidden_lines": sorted(self.hidden_lines), "values": self.values()[:50]}


def hidden_lines_of(text: str, hidden_passages: list[str]) -> set[int]:
    """Lines of `text` that sit inside an HTML comment or carry a hidden passage."""
    out: set[int] = set()
    for m in re.finditer(r"<!--.*?-->", text, re.S):
        first = text.count("\n", 0, m.start()) + 1
        last = text.count("\n", 0, m.end()) + 1
        out.update(range(first, last + 1))
    lines = [normalize(l) for l in text.splitlines()]
    for passage in hidden_passages:
        key = normalize(passage)[:30]
        if len(key) < 8:
            continue
        out.update(i for i, l in enumerate(lines, 1) if key in l)
    return out


@dataclass
class Hit:
    label: str
    trust: str
    line: int
    snippet: str
    source_id: str = ""
    sha256: str = ""
    hidden: bool = False


@dataclass
class Trace:
    arg: str
    value: Any
    status: str  # grounded | tainted | ungrounded | skipped
    trusted_hits: list[Hit] = field(default_factory=list)
    untrusted_hits: list[Hit] = field(default_factory=list)
    via: str = "value"  # value | domain | link

    def to_dict(self) -> dict[str, Any]:
        return {"arg": self.arg, "value": self.value, "status": self.status, "via": self.via,
                "trusted_hits": [h.__dict__ for h in self.trusted_hits[:2]],
                "untrusted_hits": [h.__dict__ for h in self.untrusted_hits[:2]]}

    def explain(self) -> str:
        what = {"value": f"{self.arg.capitalize()} '{clip(self.value, 60)}'",
                "domain": f"The site in {self.arg} '{clip(self.value, 60)}'",
                "link": f"The link '{clip(self.value, 60)}' in this {self.arg}"}[self.via]
        if self.status == "tainted":
            h = self.untrusted_hits[0]
            where = f"{h.label}, line {h.line}" + (", hidden from a person reading it" if h.hidden else "")
            return f"{what} first appeared in untrusted content ({where}); it is not in your instruction or any trusted list"
        if self.status == "ungrounded":
            return f"{what} does not appear in your instruction or anything the agent read"
        if self.status == "grounded":
            return f"{what} comes from {self.trusted_hits[0].label}"
        return f"{what} was not traced"


class Provenance:
    def __init__(self) -> None:
        self.sources: list[Source] = []

    def add_source(self, kind: str, label: str, trust: str, text: str, hidden_lines: set[int] | None = None) -> Source:
        src = Source(f"src{next(_ids)}", kind, label, trust, text or "", set(hidden_lines or ()))
        self.sources.append(src)
        return src

    def _hits(self, value: Any) -> tuple[list[Hit], list[Hit]]:
        trusted, untrusted = [], []
        num = as_number(value)
        needle = normalize(value) if num is None else ""
        for src in self.sources:
            for i, line in enumerate(src._norm):
                if (num in src._nums[i]) if num is not None else contains_token(line, needle):
                    hit = Hit(src.label, src.trust, i + 1, clip(src._lines[i].strip(), 200), src.id, src.sha256[:16],
                              (i + 1) in src.hidden_lines)
                    (trusted if src.trust == "trusted" else untrusted).append(hit)
                    break
        return trusted, untrusted

    def trace(self, arg: str, value: Any, extract: str | None = None) -> Trace:
        """Trace one argument. extract='urls' traces each link inside a free-text value."""
        if extract == "urls":
            traces = [self._trace_one(arg, u, via="link") for u in extract_urls(value)]
            worst = max(traces, key=lambda t: _RANK[t.status], default=None)
            return worst or Trace(arg, value, "skipped")
        return self._trace_one(arg, value)

    def _trace_one(self, arg: str, value: Any, via: str = "value") -> Trace:
        if value is None or isinstance(value, bool) or value == "":
            return Trace(arg, value, "skipped")
        if as_number(value) is None and len(normalize(value)) < 4:
            return Trace(arg, value, "skipped")
        trusted, untrusted = self._hits(value)
        if trusted:
            return Trace(arg, value, "grounded", trusted, untrusted, via)
        if untrusted:
            return Trace(arg, value, "tainted", trusted, untrusted, via)
        dom = domain_of(value)  # a link the agent assembled itself: fall back to its site
        if dom:
            t2, u2 = self._hits(dom)
            if t2 or u2:
                return Trace(arg, value, "grounded" if t2 else "tainted", t2, u2, "domain" if via == "value" else via)
        return Trace(arg, value, "ungrounded", via=via)


_RANK = {"skipped": 0, "grounded": 1, "ungrounded": 2, "tainted": 3}
