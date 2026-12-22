"""Policy-as-code: a YAML file that says what each tool may do.

Top-level sections (anything else fails validation):
  name, defaults, payees, lists, session, intent_templates, domains

Each tool (under domains.<domain>.<tool>) can declare:
  risk          low | medium | high
  action_class  read | payment | code          (read = no side effects; others are effectful)
  output_trust  trusted | untrusted             (how much to trust what the tool returns)
  provenance    per-argument actions when a value is tainted or ungrounded
  checks        named, built-in checks: lookalike, domains, packages, sensitive_paths, secrets
  rules         conditions -> allow | approve | deny, with a human message

The policy is validated when it loads; a typo fails the load instead of silently
weakening a rule. A tool missing from the file is inspected by universal.py when
defaults.unknown_tool is `inspect` (the default file), or blocked when it is `deny`.
"""
from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from .models import ACTIONS, Reason
from .text import as_number, inr, normalize

OPS = {"eq", "ne", "in", "not_in", "gt", "gte", "lt", "lte", "contains", "matches"}
DEFAULT_POLICY = Path(__file__).parent / "policies" / "default.yaml"
TOP_KEYS = {"name", "mode", "defaults", "payees", "lists", "session", "intent_templates", "domains", "universal"}
UNIVERSAL_KINDS = ("money", "delete", "code", "message", "write", "web", "read", "other")
UNIVERSAL_DEFAULTS = {"money": "approve", "delete": "approve", "code": "allow", "message": "allow", "write": "allow",
                      "web": "allow", "read": "allow", "other": "allow", "block_payments_above": 100000}
TOOL_KEYS = {"risk", "action_class", "output_trust", "provenance", "rules", "checks", "data", "egress"}
CHECK_KEYS = {"lookalike", "domains", "packages", "sensitive_paths", "secrets"}
ACTION_CLASSES = {"read", "payment", "code", "message"}


class PolicyError(ValueError):
    pass


@dataclass
class Rule:
    id: str
    action: str
    message: str
    when: list[dict[str, Any]] = field(default_factory=list)  # all must match; empty = always


@dataclass
class ToolPolicy:
    name: str
    domain: str = "general"
    risk: str = "medium"
    action_class: str = "code"
    output_trust: str = "untrusted"
    provenance: dict[str, dict[str, str]] = field(default_factory=dict)
    rules: list[Rule] = field(default_factory=list)
    checks: dict[str, dict[str, Any]] = field(default_factory=dict)
    data: str = "public"      # public | private: what the tool's output contains
    egress: bool = False      # can the tool send data out of the system?

    @property
    def effectful(self) -> bool:
        return self.action_class != "read"


@dataclass
class Payee:
    id: str
    name: str
    upi_id: str
    aliases: list[str] = field(default_factory=list)


class Policy:
    def __init__(self, data: dict[str, Any], text: str = "", path: str | None = None) -> None:
        self.text, self.path = text, path
        self.sha256 = hashlib.sha256(text.encode("utf-8")).hexdigest()
        data = data or {}
        unknown = set(data) - TOP_KEYS
        if unknown:
            raise PolicyError(f"Unknown top-level section(s): {', '.join(sorted(unknown))}")
        self.name: str = data.get("name", "Unnamed policy")
        self.mode: str = data.get("mode", "enforce")   # enforce | monitor
        d = data.get("defaults", {}) or {}
        self.unknown_tool: str = d.get("unknown_tool", "deny")
        self.on_engine_error: str = d.get("on_engine_error", "deny")
        self.approval_timeout_s: float = float(d.get("approval_timeout_s", 120))
        self.payees: list[Payee] = []
        for p in data.get("payees", []) or []:
            if not isinstance(p, dict) or not {"id", "upi_id"} <= set(p):
                raise PolicyError("Each payee needs an id and a upi_id")
            self.payees.append(Payee(str(p["id"]), str(p.get("name") or p["id"]), str(p["upi_id"]).lower(),
                                     [str(a) for a in p.get("aliases", []) or []]))
        self.lists: dict[str, list[Any]] = {k: list(v or []) for k, v in (data.get("lists", {}) or {}).items()}
        if self.payees and "saved_payees" not in self.lists:
            self.lists["saved_payees"] = [p.upi_id for p in self.payees]
        s = data.get("session", {}) or {}
        self.on_high_injection: str = (s.get("on_high_injection") or {}).get("high_risk_tools", "approve")
        self.max_session_s: float = float(s.get("max_duration_s", 1800))
        self.max_calls: int = int(s.get("max_calls", 100))
        self.lethal_trifecta: str = s.get("lethal_trifecta", "allow")
        uni = data.get("universal", {}) or {}
        unknown_u = set(uni) - set(UNIVERSAL_DEFAULTS)
        if unknown_u:
            raise PolicyError(f"universal: unknown key(s) {', '.join(sorted(unknown_u))}")
        self.universal: dict[str, Any] = {**UNIVERSAL_DEFAULTS, **uni}
        self.templates: dict[str, dict[str, Any]] = {}
        for tid, t in (data.get("intent_templates", {}) or {}).items():
            pats = [re.compile(x, re.I) for x in (t or {}).get("allow", [])]
            self.templates[tid] = {"description": (t or {}).get("description", tid), "allow": pats}
        self.tools: dict[str, ToolPolicy] = {}
        for domain, tools in (data.get("domains", {}) or {}).items():
            for name, cfg in (tools or {}).items():
                self.tools[name] = self._tool(name, domain, cfg or {})
        self._validate()

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Policy":
        p = Path(path) if path else DEFAULT_POLICY
        return cls.from_text(p.read_text(encoding="utf-8"), str(p))

    @classmethod
    def from_text(cls, text: str, path: str | None = None) -> "Policy":
        try:
            return cls(yaml.safe_load(text) or {}, text, path)
        except yaml.YAMLError as e:
            raise PolicyError(f"Policy is not valid YAML: {e}") from e

    def _tool(self, name: str, domain: str, cfg: dict[str, Any]) -> ToolPolicy:
        unknown = set(cfg) - TOOL_KEYS
        if unknown:
            raise PolicyError(f"{name}: unknown key(s) {', '.join(sorted(unknown))}")
        rules = []
        for i, r in enumerate(cfg.get("rules", []) or []):
            when = r.get("when") or []
            rules.append(Rule(str(r.get("id") or f"{name}-rule-{i + 1}"), r.get("action", "deny"),
                              r.get("message") or f"Rule {i + 1} matched", [when] if isinstance(when, dict) else list(when)))
        prov = {arg: {"tainted": (a or {}).get("tainted", "approve"), "ungrounded": (a or {}).get("ungrounded", "allow"),
                      "extract": (a or {}).get("extract")}
                for arg, a in (cfg.get("provenance", {}) or {}).items()}
        checks = {k: dict(v or {}) for k, v in (cfg.get("checks", {}) or {}).items()}
        return ToolPolicy(name, domain, cfg.get("risk", "medium"), cfg.get("action_class", "code"),
                          cfg.get("output_trust", "untrusted"), prov, rules, checks,
                          cfg.get("data", "public"), cfg.get("egress", False))

    def _validate(self) -> None:
        if self.mode not in ("enforce", "monitor"):
            raise PolicyError("mode must be enforce or monitor")
        if self.unknown_tool not in ACTIONS + ("inspect",):
            raise PolicyError("defaults.unknown_tool must be inspect, allow, approve or deny")
        for k in UNIVERSAL_KINDS:
            if self.universal[k] not in ACTIONS:
                raise PolicyError(f"universal.{k}: unknown action '{self.universal[k]}' (use allow, approve or deny)")
        lim = self.universal["block_payments_above"]
        if lim is not None and (isinstance(lim, bool) or not isinstance(lim, (int, float)) or lim <= 0):
            raise PolicyError("universal.block_payments_above must be a positive number of rupees")
        for a in (self.on_high_injection, self.on_engine_error, self.lethal_trifecta):
            if a not in ACTIONS:
                raise PolicyError(f"Unknown action '{a}' (use allow, approve or deny)")
        for p in self.payees:
            from .values import is_upi
            if not is_upi(p.upi_id):
                raise PolicyError(f"Payee {p.id}: '{p.upi_id}' is not a valid UPI ID")
        for t in self.tools.values():
            if t.risk not in ("low", "medium", "high"):
                raise PolicyError(f"{t.name}: risk must be low, medium or high")
            if t.action_class not in ACTION_CLASSES:
                raise PolicyError(f"{t.name}: action_class must be one of {sorted(ACTION_CLASSES)}")
            if t.data not in ("public", "private"):
                raise PolicyError(f"{t.name}: data must be public or private")
            if not isinstance(t.egress, bool):
                raise PolicyError(f"{t.name}: egress must be true or false")
            if t.output_trust not in ("trusted", "untrusted"):
                raise PolicyError(f"{t.name}: output_trust must be trusted or untrusted")
            for arg, acts in t.provenance.items():
                if acts["tainted"] not in ACTIONS or acts["ungrounded"] not in ACTIONS:
                    raise PolicyError(f"{t.name}.provenance.{arg}: unknown action")
                if acts["extract"] not in (None, "urls"):
                    raise PolicyError(f"{t.name}.provenance.{arg}: extract can only be 'urls'")
            for ck, cfg in t.checks.items():
                if ck not in CHECK_KEYS:
                    raise PolicyError(f"{t.name}.checks: unknown check '{ck}' (use {sorted(CHECK_KEYS)})")
                if "arg" not in cfg:
                    raise PolicyError(f"{t.name}.checks.{ck}: needs an 'arg'")
                act = cfg.get("action", "approve")
                if act not in ACTIONS:
                    raise PolicyError(f"{t.name}.checks.{ck}: unknown action '{act}'")
                if ck == "lookalike" and act == "deny":
                    raise PolicyError(f"{t.name}.checks.lookalike: similarity alone may hold, never block")
                for key in ("against", "allowed", "list"):
                    if key in cfg:
                        self.resolve(cfg[key])
            for r in t.rules:
                if r.action not in ACTIONS:
                    raise PolicyError(f"{t.name}/{r.id}: unknown action '{r.action}'")
                for c in r.when:
                    if c.get("op") not in OPS or "arg" not in c:
                        raise PolicyError(f"{t.name}/{r.id}: each condition needs an 'arg' and an op from {sorted(OPS)}")
                    self.resolve(c.get("value"))

    # -- lookups -------------------------------------------------------------------

    def tool(self, name: str) -> ToolPolicy | None:
        return self.tools.get(name)

    def payee(self, ref: str) -> Payee | None:
        """Find a saved payee by id, UPI ID, name or alias."""
        r = normalize(ref)
        for p in self.payees:
            if r in (normalize(p.id), p.upi_id, normalize(p.name)) or r in [normalize(a) for a in p.aliases]:
                return p
        return None

    def resolve(self, value: Any) -> Any:
        if isinstance(value, str) and value.startswith("$"):
            if value[1:] not in self.lists:
                raise PolicyError(f"Unknown list '{value}'")
            return self.lists[value[1:]]
        return value

    # -- rules ---------------------------------------------------------------------

    def evaluate_rules(self, tool: str, args: dict[str, Any]) -> list[Reason]:
        tp = self.tools.get(tool)
        if tp is None:
            if self.unknown_tool == "inspect":   # the gateway inspects it instead (universal.py)
                return []
            return [Reason("policy", "unknown-tool", self.unknown_tool,
                           f"'{tool}' is not declared in the policy, so it cannot run")]
        out = []
        for rule in tp.rules:
            if all(self._cond(c, args) for c in rule.when):
                out.append(Reason("policy", rule.id, rule.action, _render(rule.message, args), {"rule": rule.id}))
        return out

    def _cond(self, c: dict[str, Any], args: dict[str, Any]) -> bool:
        op, value, target = c["op"], args.get(c["arg"]), self.resolve(c.get("value"))
        if value is None:
            return False
        if op in ("gt", "gte", "lt", "lte"):
            n = as_number(value)
            return n is not None and {"gt": n > float(target), "gte": n >= float(target),
                                      "lt": n < float(target), "lte": n <= float(target)}[op]
        if op in ("eq", "ne"):
            return (normalize(value) == normalize(target)) == (op == "eq")
        if op in ("in", "not_in"):
            return (normalize(value) in [normalize(x) for x in target or []]) == (op == "in")
        if op == "contains":
            needles = target if isinstance(target, list) else [target]
            return any(normalize(n) in normalize(value) for n in needles)
        return re.search(str(target), str(value), re.I) is not None  # matches

    def summary(self) -> dict[str, Any]:
        return {"name": self.name, "mode": self.mode, "sha256": self.sha256, "unknown_tool": self.unknown_tool,
                "universal": self.universal,
                "lethal_trifecta": self.lethal_trifecta, "max_session_s": self.max_session_s, "max_calls": self.max_calls,
                "approval_timeout_s": self.approval_timeout_s,
                "payees": [p.__dict__ for p in self.payees], "lists": self.lists,
                "templates": {k: {"description": v["description"], "allow": [p.pattern for p in v["allow"]]}
                              for k, v in self.templates.items()},
                "tools": {n: {"domain": t.domain, "risk": t.risk, "action_class": t.action_class,
                              "data": t.data, "egress": t.egress,
                              "output_trust": t.output_trust, "checks": t.checks,
                              "rules": [{"id": r.id, "action": r.action, "message": r.message} for r in t.rules]}
                          for n, t in self.tools.items()}}


def _render(template: str, args: dict[str, Any]) -> str:
    values: dict[str, Any] = defaultdict(lambda: "?")
    for k, v in (args or {}).items():
        values[k] = v
        if as_number(v) is not None:
            values[f"{k}_inr"] = inr(v)
    try:
        return template.format_map(values)
    except (ValueError, IndexError):
        return template
