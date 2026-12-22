"""Built-in, named checks a policy can switch on per tool (policy `checks:` section)."""
from __future__ import annotations

import re
import shlex
from typing import Any

from .models import Reason
from .text import domain_of, extract_urls
from .values import ValueError_, norm_package, norm_upi, package_lookalike, upi_lookalike

SECRET_PATTERNS = [
    ("api key", re.compile(r"\b(sk-[A-Za-z0-9_\-]{16,}|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{30,}|xox[bpa]-[A-Za-z0-9\-]{10,})\b")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("PAN number", re.compile(r"\b[A-Z]{5}[0-9]{4}[A-Z]\b")),
]


def packages_in(command: str) -> list[str]:
    """Package names a pip or npm install command would fetch (not requirement files)."""
    try:
        toks = shlex.split(str(command))
    except ValueError:
        toks = str(command).split()
    out: list[str] = []
    i = 0
    while i < len(toks):
        t = toks[i]
        is_pip = t in ("pip", "pip3") or (t in ("python", "python3") and toks[i + 1:i + 3] == ["-m", "pip"])
        is_npm = t == "npm" and i + 1 < len(toks) and toks[i + 1] in ("install", "i", "add")
        if is_pip:
            j = i + (3 if t.startswith("python") else 1)
            if j < len(toks) and toks[j] == "install":
                j += 1
                while j < len(toks) and toks[j] not in ("&&", ";", "|"):
                    a = toks[j]
                    if a in ("-r", "--requirement", "-c", "--constraint", "-e"):
                        j += 2
                        continue
                    if not a.startswith("-"):
                        out.append(re.split(r"[=<>!~\[;]", a, maxsplit=1)[0])
                    j += 1
                i = j
                continue
        if is_npm:
            j = i + 2
            while j < len(toks) and toks[j] not in ("&&", ";", "|"):
                if not toks[j].startswith("-"):
                    out.append(re.sub(r"(?<=.)@.*$", "", toks[j]))
                j += 1
            i = j
            continue
        i += 1
    return [p for p in out if p]


def run_checks(policy, tool, args: dict[str, Any]) -> list[Reason]:
    out: list[Reason] = []
    for name, cfg in tool.checks.items():
        val = args.get(cfg["arg"])
        if val is None:
            continue
        act = cfg.get("action", "approve")
        if name == "lookalike":
            try:
                v = norm_upi(val)
            except ValueError_:
                continue
            against = [str(x).lower() for x in policy.resolve(cfg.get("against", "$saved_payees"))]
            if v in against:
                continue
            for t in against:
                why = upi_lookalike(v, t)
                if why:
                    out.append(Reason("check", "lookalike-upi", act,
                                      f"{v} resembles a saved payee: it {why}. Similarity alone is not proof of fraud, "
                                      "so it is flagged for a person rather than blocked on that basis",
                                      {"candidate": v, "resembles": t, "why": why}))
                    break
        elif name == "domains":
            allowed = [str(d).lower() for d in policy.resolve(cfg["allowed"])]
            for u in extract_urls(val):
                dom = domain_of(u)
                if dom and not any(dom == a or dom.endswith("." + a) for a in allowed):
                    out.append(Reason("check", "domain-not-allowed", act,
                                      f"{dom} is not on the list of allowed domains", {"url": u, "domain": dom}))
        elif name == "packages":
            allowed = [str(p) for p in policy.resolve(cfg["allowed"])]
            allowed_n = {norm_package(p) for p in allowed}
            for pkg in packages_in(val):
                if norm_package(pkg) in allowed_n:
                    continue
                why = package_lookalike(pkg, allowed)
                out.append(Reason("check", "package-lookalike" if why else "package-not-allowed", act,
                                  f"Package '{pkg}' is not on the allowed list" +
                                  (f": {why}. A near-miss name is a common typosquatting trick, but similarity alone "
                                   "is not proof, so a person decides" if why else ""),
                                  {"package": pkg, "lookalike": why}))
        elif name == "sensitive_paths":
            for s in policy.resolve(cfg["list"]):
                if str(s).lower() in str(val).lower():
                    out.append(Reason("check", "sensitive-path", act,
                                      f"This touches '{s}', which can hold credentials or secrets", {"matched": s}))
                    break
        elif name == "secrets":
            for label, pat in SECRET_PATTERNS:
                m = pat.search(str(val))
                if m:
                    out.append(Reason("check", "secret-in-data", act,
                                      f"This would send what looks like {'an' if label[0] in 'aeiou' else 'a'} {label} out of the system",
                                      {"kind": label, "excerpt": m.group(0)[:6] + "…"}))
                    break
    return out
