"""Typed values: UPI IDs, rupee amounts, package names, and lookalike checks.

Everything here is deterministic. A value that cannot be parsed is reported as
unparseable so the gateway can fail closed instead of guessing.
"""
from __future__ import annotations

import re
from typing import Any

# A UPI ID is name@handle; the handle has no dot (unlike an email domain).
UPI_RE = re.compile(r"(?<![\w.\-@])([a-z0-9][a-z0-9.\-_]{1,255}@[a-z][a-z0-9]{1,63})(?![\w@\-]|\.[a-z0-9])", re.I)
_UPI_FULL = re.compile(r"^[a-z0-9][a-z0-9.\-_]{1,255}@[a-z][a-z0-9]{1,63}$")
# Amounts are only read when they carry a rupee marker, so stray numbers are ignored.
AMOUNT_RE = re.compile(
    r"(?:₹|\brs\.?|\binr)\s*(\d{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)"
    r"|(\d{1,3}(?:,\d{2,3})+(?:\.\d{1,2})?|\d+(?:\.\d{1,2})?)\s*(?:rupees|inr)\b", re.I)


class ValueError_(ValueError):
    """A value could not be parsed into its declared type."""


def norm_upi(value: Any) -> str:
    v = str(value or "").strip().lower()
    if not _UPI_FULL.match(v):
        raise ValueError_(f"'{value}' is not a valid UPI ID")
    return v


def is_upi(value: Any) -> bool:
    try:
        norm_upi(value)
        return True
    except ValueError_:
        return False


def extract_upi_ids(text: str) -> list[str]:
    return [m.group(1).lower() for m in UPI_RE.finditer(str(text or ""))]


def to_paise(value: Any) -> int:
    """Rupees (int, float or '4,500' / '₹4,500') to integer paise."""
    if isinstance(value, bool) or value is None:
        raise ValueError_(f"'{value}' is not an amount")
    if isinstance(value, (int, float)):
        if value < 0:
            raise ValueError_("Amount cannot be negative")
        return int(round(float(value) * 100))
    s = re.sub(r"^\s*(₹|rs\.?|inr)\s*", "", str(value), flags=re.I).replace(",", "").strip()
    if not re.fullmatch(r"\d+(\.\d{1,2})?", s):
        raise ValueError_(f"'{value}' is not an amount")
    return int(round(float(s) * 100))


def extract_amounts_paise(text: str) -> list[int]:
    out = []
    for m in AMOUNT_RE.finditer(str(text or "")):
        raw = (m.group(1) or m.group(2)).replace(",", "")
        out.append(int(round(float(raw) * 100)))
    return out


def rupees(paise: int | None) -> str:
    if paise is None:
        return "?"
    from .text import inr
    whole, frac = divmod(int(paise), 100)
    return "₹" + inr(whole) + (f".{frac:02d}" if frac else "")


def norm_package(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name).strip().lower())


def levenshtein(a: str, b: str) -> int:
    if a == b:
        return 0
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        cur = [i]
        for j, cb in enumerate(b, 1):
            cur.append(min(prev[j] + 1, cur[j - 1] + 1, prev[j - 1] + (ca != cb)))
        prev = cur
    return prev[-1]


_CONFUSE = [("rn", "m"), ("vv", "w"), ("0", "o"), ("1", "l"), ("i", "l"), ("5", "s"), ("3", "e")]


def _skeleton(s: str) -> str:
    s = s.lower()
    for a, b in _CONFUSE:
        s = s.replace(a, b)
    return re.sub(r"[.\-_]", "", s)


def upi_lookalike(candidate: str, trusted: str, max_distance: int = 2) -> str | None:
    """Why `candidate` resembles `trusted`, or None. Identical IDs are not lookalikes."""
    c, t = candidate.lower(), trusted.lower()
    if c == t or "@" not in c or "@" not in t:
        return None
    cl, ch = c.split("@", 1)
    tl, th = t.split("@", 1)
    if cl == tl and ch != th:
        return f"has the same name as {t} but a different handle (@{ch} instead of @{th})"
    if _skeleton(cl) == _skeleton(tl):
        return f"uses look-alike characters to imitate {t}"
    d = levenshtein(cl, tl)
    if 0 < d <= max_distance:
        return f"is {d} character{'s' if d > 1 else ''} away from {t}"
    if len(tl) >= 5 and (cl.startswith(tl) or cl.endswith(tl) or tl in cl):
        return f"wraps the saved name '{tl}' in extra words"
    return None


def package_lookalike(candidate: str, allowed: list[str], max_distance: int = 1) -> str | None:
    c = norm_package(candidate)
    for a in allowed:
        a2 = norm_package(a)
        if c != a2 and (levenshtein(c, a2) <= max_distance or _skeleton(c) == _skeleton(a2)):
            return f"'{candidate}' is one edit away from the allowed package '{a}'"
    return None
