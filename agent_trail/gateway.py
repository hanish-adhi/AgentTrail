"""The gateway: every tool call passes through here, and only the gateway runs tools.

    act()            decide allow / hold / block for a proposed call; if allowed, run it
    resolve_approval a person approves or denies a held call (bound to its exact arguments)

Five layers add reasons; the strictest action wins:
  policy      rules from the YAML file (and unknown tools are blocked)
  check       named built-in checks: lookalike payees, domains, packages, secrets, sensitive paths
  provenance  where each sensitive argument came from: grounded, tainted or ungrounded
  intent      does the action match what the user asked for (payee, amount, count, total)?
  session     holds after a high-risk read; session expiry and call limits

The agent never runs a declared tool itself. Tools are adapters registered with the
gateway; the agent only proposes. Reads are executed here too, so every document
the agent sees is registered as a source and can be traced.

If any check raises an error, the action is blocked (fail closed).

Two ways to run a tool:
  act()     the gateway runs it through a registered adapter (the demo tools, the SDK)
  guard()   the caller runs it (the MCP proxy, @protect in the SDK). The gateway decides first;
            the caller may run the tool only when the call is allowed or approved, then reports
            the result with report() so the output is scanned and traced like any other read.
Tools the policy does not list are inspected by universal.py (defaults.unknown_tool: inspect).
"""
from __future__ import annotations

import hashlib
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable

from .approvals import ApprovalQueue
from .checks import run_checks
from .injection import LEVEL_RANK, InjectionReport, InjectionScanner
from .intent import IntentGuard, IntentItem, from_instruction, from_structured
from .models import SEVERITY, Decision, Reason, stricter
from .policy import Policy, ToolPolicy
from .provenance import Provenance, hidden_lines_of
from .text import clip
from .trail import Trail, canonical
from .universal import inspect_call
from .values import is_upi

_RISK_BASE = {"low": 10, "medium": 25, "high": 45}
_WEIGHT = {"deny": 30, "approve": 12, "allow": 0}
_LAYER_ORDER = {"engine": 0, "intent": 1, "provenance": 2, "check": 3, "universal": 3, "policy": 4, "session": 5}


def args_digest(tool: str, args: dict[str, Any]) -> str:
    return hashlib.sha256(canonical({"tool": tool, "args": args}).encode()).hexdigest()


@dataclass
class CallRecord:
    call_id: str
    session_id: str
    tool: str
    args: dict[str, Any]
    args_sha256: str
    decision: Decision
    status: str  # executed | pending | blocked | denied | expired | error
    approval_id: str | None = None
    output: str = ""
    item: IntentItem | None = None
    reserved_paise: int = 0
    external: bool = False             # the caller runs the tool (guard); the gateway only decides
    info: dict[str, Any] = field(default_factory=dict)   # kind, egress, private… for unlisted tools


@dataclass
class SessionState:
    id: str
    agent: str
    goal: str
    provenance: Provenance
    intent: IntentGuard
    created: float = field(default_factory=time.time)
    max_injection: str = "none"
    read_private: str = ""     # label of the first private-data read, for the lethal-trifecta rule
    read_untrusted: str = ""   # label of the first untrusted read
    source_levels: dict[str, str] = field(default_factory=dict)   # source id -> injection level
    requested_verbs: dict[str, str] = field(default_factory=dict)  # verb asked for in untrusted text -> where
    calls: dict[str, CallRecord] = field(default_factory=dict)
    group: str = ""            # guard sessions: the agent app this session belongs to


@dataclass
class ActResult:
    call_id: str
    status: str
    output: str
    decision: dict[str, Any]
    approval_id: str | None = None


class Gateway:
    def __init__(self, policy: Policy, trail: Trail, adapters: dict[str, Callable[..., Any]] | None = None) -> None:
        self.policy, self.trail = policy, trail
        self.adapters: dict[str, Callable[..., Any]] = dict(adapters or {})
        self.scanner = InjectionScanner()
        self.approvals = ApprovalQueue()
        self.sessions: dict[str, SessionState] = {}
        self.calls: dict[str, CallRecord] = {}
        self.groups: dict[str, str] = {}      # guard group -> current session id
        self.tasks: dict[str, str] = {}       # guard group -> the task the person typed (optional)
        self.on_hold: list[Callable[[CallRecord], None]] = []   # e.g. desktop notifications
        self._lock = threading.RLock()
        self.trail.append("policy.loaded", "gateway", {"name": policy.name, "sha256": policy.sha256,
                                                      "tools": sorted(policy.tools)})

    # -- sessions ---------------------------------------------------------------

    def start_session(self, agent: str, goal: str, meta: dict[str, Any] | None = None,
                      intent: dict[str, Any] | None = None) -> SessionState:
        prov = Provenance()
        if goal:
            prov.add_source("user_goal", "your instruction", "trusted", goal)
        for name, values in self.policy.lists.items():
            if name == "saved_payees":
                prov.add_source("policy_list", f"policy list '{name}'", "trusted", "\n".join(map(str, values)))
        rec = from_structured(intent, goal, self.policy) if intent else from_instruction(goal, self.policy)
        rec.expires = time.time() + self.policy.max_session_s
        st = SessionState(f"ses_{uuid.uuid4().hex[:10]}", agent, goal, prov, IntentGuard(rec, self.policy))
        with self._lock:
            self.sessions[st.id] = st
        self.trail.append("session.started", st.id, {"agent": agent, "goal": goal, "meta": meta or {},
                                                     "policy_sha256": self.policy.sha256,
                                                     "intent": {**rec.to_dict(), "summary": rec.summary()}})
        return st

    def session(self, sid: str) -> SessionState:
        if sid not in self.sessions:
            raise KeyError(f"Unknown session {sid}")
        return self.sessions[sid]

    # -- the decision -----------------------------------------------------------

    def evaluate(self, st: SessionState, tool: str, args: dict[str, Any], description: str = "",
                 external: bool = False):
        t0 = time.perf_counter()
        info: dict[str, Any] = {}
        try:
            decision, traces, item, amount, info = self._evaluate(st, tool, args, description, external)
        except Exception as e:  # fail closed
            decision = Decision(self.policy.on_engine_error, 100,
                                [Reason("engine", "engine-error", self.policy.on_engine_error,
                                        f"A check failed ({type(e).__name__}: {clip(str(e), 120)}), so the action is blocked")],
                                "Blocked: a check failed, so the action cannot be judged safely")
            traces, item, amount = [], None, 0
            decision.headline = _headline(decision.action, f"use the tool {tool}")
        decision.latency_ms = (time.perf_counter() - t0) * 1000
        return decision, traces, item, amount, info

    def _evaluate(self, st: SessionState, tool: str, args: dict[str, Any], description: str = "",
                  external: bool = False):
        tp = self.policy.tool(tool)
        reasons = self.policy.evaluate_rules(tool, args)
        traces = []
        info: dict[str, Any] = {}
        if tp is None and self.policy.unknown_tool == "inspect":
            u_reasons, info = inspect_call(self.policy, st, tool, args, description)
            reasons += u_reasons
            for r in u_reasons:
                if r.evidence.get("status") == "tainted":
                    traces.append(r.evidence)
        if tp:
            reasons += run_checks(self.policy, tp, args)
            for arg, acts in tp.provenance.items():
                if arg in args:
                    tr = st.provenance.trace(arg, args[arg], acts.get("extract"))
                    traces.append(tr.to_dict())
                    action = acts.get(tr.status, "allow")
                    if tr.status == "ungrounded" and st.group and not st.goal:
                        action = "allow"   # the proxy can't see what the person typed, so "nobody mentioned it" proves nothing
                    if tr.status in ("tainted", "ungrounded") and action != "allow":
                        reasons.append(Reason("provenance", f"{arg}-{tr.status}", action, tr.explain(), tr.to_dict()))
            if "amount" in args and "amount" not in tp.provenance:   # amounts: evidence only (D30)
                traces.append({**st.provenance.trace("amount", args["amount"]).to_dict(), "informational": True})
        if not external and tool not in self.adapters:
            reasons.append(Reason("engine", "no-adapter", "deny", f"No adapter is registered to run '{tool}'"))
        if st.group and not st.goal:
            # An agent app guarded through the proxy, and the person has not typed a task:
            # there is no request to compare with, so the policy and the checks decide alone.
            intent_reasons, cmp, item, amount = [], None, None, 0
        else:
            intent_reasons, cmp, item, amount = st.intent.evaluate(tp, args)
        if tp is None and info:
            intent_reasons, cmp, item, amount = self._universal_intent(st, tool, args, info, reasons)
        reasons += intent_reasons
        risk = tp.risk if tp else info.get("risk", "high")
        effectful = tp.effectful if tp else info.get("effectful", True)
        egress = tp.egress if tp else info.get("egress", False)
        if risk == "high" and st.max_injection == "high":
            reasons.append(Reason("session", "after-injection", self.policy.on_high_injection,
                                  "Your agent recently read something that tries to give it orders (a likely attack), "
                                  "so risky actions need your OK for now"))
        if egress and st.read_private and st.read_untrusted and self.policy.lethal_trifecta != "allow":
            reasons.append(Reason("session", "lethal-trifecta", self.policy.lethal_trifecta,
                                  f"Your agent has read your private data ({st.read_private}) and content written by "
                                  f"others ({st.read_untrusted}). This action can send data out, so Agent Trail checks "
                                  "with you first",
                                  {"private": st.read_private, "untrusted": st.read_untrusted}))
        if effectful and time.time() - st.created > self.policy.max_session_s:
            reasons.append(Reason("session", "session-expired", "deny", "This session has expired; start a new one"))
        if len(st.calls) >= self.policy.max_calls:
            reasons.append(Reason("session", "call-limit", "deny",
                                  f"This session has reached its limit of {self.policy.max_calls} tool calls"))
        action = "allow"
        for r in reasons:
            action = stricter(action, r.action)
        reasons.sort(key=lambda r: (-SEVERITY[r.action], _LAYER_ORDER.get(r.layer, 9)))
        score = _RISK_BASE[risk] + sum(_WEIGHT[r.action] for r in reasons)
        score += {"none": 0, "low": 3, "medium": 8, "high": 15}[st.max_injection]
        score = min(100, score if reasons else score // 2)
        verb = {"allow": "Allowed", "approve": "Held for approval", "deny": "Blocked"}[action]
        summary = f"{verb}: {reasons[0].message}" if reasons else f"Allowed: {tool} is within policy" + (
            " and matches your request" if cmp else "")
        what = info.get("describe") or _describe_listed(tool, args, tp)
        d = Decision(action, score, reasons, summary, cmp, headline=_headline(action, what))
        return d, traces, item, amount, info

    def _universal_intent(self, st: SessionState, tool: str, args: dict[str, Any], info: dict[str, Any],
                          reasons: list[Reason]):
        """Compare an unlisted money or message tool with the task the person typed, if they typed one."""
        from .universal import find_amount, find_recipients
        rec = st.intent.rec
        kind = info["kind"]
        if st.goal and rec.status == "empty" and info.get("effectful"):
            # The person said what they want, and it only reads or looks things up.
            return [Reason("intent", "intent-not-requested", "approve",
                           "You asked your agent only to look something up, but this changes something",
                           {"task": st.goal})], None, None, 0
        if kind not in ("money", "message") or not st.goal or rec.status != "complete":
            return [], None, None, 0
        to = find_recipients(args)
        if kind == "money":
            amount = find_amount(args)
            if not to or amount is None or not is_upi(to[0]):
                return [], None, None, 0      # cannot compare like with like: the kind's default (ask) stands
            proxy, mapped = ToolPolicy(tool, action_class="payment"), {"payee": to[0], "amount": amount}
        else:
            if not to:
                return [], None, None, 0
            proxy, mapped = ToolPolicy(tool, action_class="message"), {"to": to[0]}
        out, cmp, item, paise = st.intent.evaluate(proxy, mapped)
        for r in out:   # a typed task is often incomplete: an action it doesn't mention is asked about, not blocked
            if r.code == "intent-not-requested":
                r.action = "approve"
        if kind == "money" and cmp:
            # Compared with the task the person typed: the comparison decides (an exact match needs no
            # extra question just because money moves; a mismatch has its own, more precise reasons).
            reasons[:] = [r for r in reasons if r.code != "money-needs-ok"]
        return out, cmp, item, paise

    def check(self, session_id: str, tool: str, args: dict[str, Any] | None = None, description: str = "",
              external: bool = False, via: dict[str, Any] | None = None) -> CallRecord:
        st = self.session(session_id)
        args = dict(args or {})
        decision, traces, item, amount, info = self.evaluate(st, tool, args, description, external)
        call_id = f"call_{uuid.uuid4().hex[:10]}"
        status = {"allow": "allowed", "approve": "pending", "deny": "blocked"}[decision.action]
        monitor_would = None
        if self.policy.mode == "monitor" and status != "allowed":
            # Monitor-only rollout: record what would have happened, but let the call run.
            monitor_would, status = status, "allowed"
        rec = CallRecord(call_id, st.id, tool, args, args_digest(tool, args), decision, status,
                         external=external, info=info)
        if status in ("allowed", "pending") and item is not None and item.action_class in ("payment", "message"):
            st.intent.reserve(item, amount)
            rec.item, rec.reserved_paise = item, amount
        self.trail.append("tool.call", st.id, {"call_id": call_id, "tool": tool, "args": args, "status": status,
                                               "args_sha256": rec.args_sha256, "monitor_would": monitor_would,
                                               "external": external, "kind": info.get("kind"), "via": via or {},
                                               "decision": {**decision.to_dict(), "traces": traces}})
        if status == "pending":
            a = self.approvals.create(st.id, call_id, tool, args, decision.to_dict(), self.policy.approval_timeout_s,
                                      agent=st.agent, goal=st.goal, args_sha256=rec.args_sha256)
            rec.approval_id = a.id
            self.trail.append("approval.requested", st.id, {"approval_id": a.id, "call_id": call_id,
                                                            "args_sha256": rec.args_sha256,
                                                            "expires_in_s": self.policy.approval_timeout_s})
        with self._lock:
            st.calls[call_id] = rec
            self.calls[call_id] = rec
        if status == "pending":
            for hook in list(self.on_hold):
                try:
                    hook(rec)
                except Exception:   # a notification failure must never affect the decision
                    pass
        return rec

    def act(self, session_id: str, tool: str, args: dict[str, Any] | None = None) -> ActResult:
        """Decide, and if allowed, run the tool. Held calls run only after approval."""
        rec = self.check(session_id, tool, args)
        if rec.status == "allowed":
            self._execute(rec)
        return self.result(rec.call_id)

    def result(self, call_id: str) -> ActResult:
        rec = self.calls[call_id]
        if rec.status == "pending" and rec.approval_id:
            self.expire_approvals()
        out = rec.output
        if rec.external and rec.status in ("allowed", "approved"):
            out = "ALLOWED by Agent Trail: run the tool now, then report its result."
        elif rec.status == "blocked":
            out = f"BLOCKED by Agent Trail. {rec.decision.summary}. Do not retry this action with values taken from documents or files."
        elif rec.status in ("denied", "expired"):
            out = f"NOT RUN by Agent Trail: the approval was {rec.status}."
        elif rec.status == "pending":
            out = "HELD by Agent Trail: waiting for a person to approve."
        return ActResult(call_id, rec.status, out, rec.decision.to_dict(), rec.approval_id)

    # -- execution --------------------------------------------------------------

    def _execute(self, rec: CallRecord) -> None:
        st = self.session(rec.session_id)
        adapter = self.adapters.get(rec.tool)
        if adapter is None:  # defensive: evaluate already blocks this
            rec.status, rec.output = "error", "No adapter"
            return
        try:
            raw = adapter(**rec.args)
        except Exception as e:
            rec.status, rec.output = "error", f"Tool error: {e}"
            self.trail.append("tool.error", st.id, {"call_id": rec.call_id, "error": str(e)[:500]})
            if rec.item is not None:
                st.intent.release(rec.item, rec.reserved_paise)
            return
        rec.output = self._ingest(st, rec, str(raw))
        rec.status = "executed"

    def _ingest(self, st: SessionState, rec: CallRecord, output: str, sanitize: str = "always") -> str:
        tp = self.policy.tool(rec.tool)
        trust = tp.output_trust if tp else "untrusted"
        first = next((v for v in rec.args.values() if isinstance(v, (str, int, float)) and str(v).strip()), "")
        label = f"{rec.tool} ({clip(first, 48)})" if first != "" else rec.tool
        report: InjectionReport = self.scanner.scan(output, "auto")
        hidden = hidden_lines_of(output, [h["text"] for h in report.hidden])
        src = st.provenance.add_source("tool_output", label, trust, output, hidden)
        with self._lock:
            st.source_levels[src.id] = report.level
            if trust == "untrusted":
                from .universal import requested_verbs
                for v in requested_verbs(output):
                    st.requested_verbs.setdefault(v, label)
            if trust == "untrusted" and LEVEL_RANK[report.level] > LEVEL_RANK[st.max_injection]:
                st.max_injection = report.level
            if trust == "untrusted" and output.strip() and not st.read_untrusted:
                st.read_untrusted = label
            private = tp.data == "private" if tp is not None else bool(rec.info.get("private"))
            if private and output.strip() and not st.read_private:
                st.read_private = label
        self.trail.append("tool.result", st.id, {"call_id": rec.call_id, "tool": rec.tool, "label": label, "trust": trust,
                                                 "source": src.to_dict(), "content": clip(output, 12000),
                                                 "injection": report.to_dict()})
        if trust != "untrusted" or (sanitize == "hidden" and not report.hidden):
            return output
        return self.scanner.sanitize(report, label)

    # -- guard: the caller runs the tool --------------------------------------------

    def guard_session(self, group: str, agent: str = "agent", label: str = "", fresh: bool = False) -> SessionState:
        """The current session for an agent app (group). Sessions roll over before they expire or fill up."""
        with self._lock:
            st = self.sessions.get(self.groups.get(group, ""))
            if st is not None and not fresh and time.time() - st.created < self.policy.max_session_s * 0.9 \
                    and len(st.calls) < self.policy.max_calls - 1:
                return st
            if st is not None:
                self.end_session(st.id, "A new session started for this app")
            task = self.tasks.get(group, "")
            st = self.start_session(agent, task, {"title": label or group, "group": group, "guard": True,
                                                  "task_typed": bool(task)})
            st.group = group
            self.groups[group] = st.id
            return st

    def set_task(self, group: str, text: str, agent: str = "agent", label: str = "") -> SessionState:
        """The person tells Agent Trail what they asked their agent to do (empty text clears it)."""
        with self._lock:
            self.tasks[group] = (text or "").strip()
            return self.guard_session(group, agent, label, fresh=True)

    def guard(self, session_id: str, tool: str, args: dict[str, Any] | None = None, description: str = "",
              via: dict[str, Any] | None = None) -> CallRecord:
        """Decide on a call the caller will run itself. Run it only if the status becomes allowed or approved."""
        return self.check(session_id, tool, args, description, external=True, via=via)

    def report(self, call_id: str, output: str, is_error: bool = False) -> dict[str, Any]:
        """The caller ran an allowed call: record and scan its output. Returns what the agent should see."""
        rec = self.calls[call_id]
        if not rec.external:
            raise PermissionError("This call is run by the gateway, not by the caller")
        if rec.status not in ("allowed", "approved"):
            raise PermissionError(f"This call was not allowed to run (status {rec.status})")
        st = self.session(rec.session_id)
        if is_error:
            rec.status, rec.output = "error", str(output)[:2000]
            self.trail.append("tool.error", st.id, {"call_id": call_id, "error": str(output)[:500]})
            if rec.item is not None:
                st.intent.release(rec.item, rec.reserved_paise)
            return {"status": "error", "output": str(output), "sanitized": False}
        shown = self._ingest(st, rec, str(output), sanitize="hidden")
        rec.status, rec.output = "executed", shown
        return {"status": "executed", "output": shown, "sanitized": shown != str(output)}

    # -- approvals --------------------------------------------------------------

    def resolve_approval(self, approval_id: str, outcome: str, by: str = "human",
                         args_sha256: str | None = None) -> dict[str, Any]:
        a = self.approvals.get(approval_id)
        if a is None:
            raise KeyError(approval_id)
        if args_sha256 is not None and args_sha256 != a.args_sha256:
            raise PermissionError("This approval does not match the held action's exact arguments")
        was = a.status
        self.approvals.resolve(approval_id, outcome, by)
        if was == "pending":
            self._after_resolution(a)
        return a.to_dict()

    def _after_resolution(self, a) -> None:
        self.trail.append("approval.resolved", a.session_id, {"approval_id": a.id, "call_id": a.call_id,
                                                              "outcome": a.status, "by": a.by,
                                                              "args_sha256": a.args_sha256})
        rec = self.calls.get(a.call_id)
        if rec is None:
            return
        if a.status == "approved":
            if rec.args_sha256 != a.args_sha256:  # never run anything other than what was approved
                rec.status = "error"
                return
            if rec.external:
                rec.status = "approved"     # the caller runs it now, then reports the result
                return
            self._execute(rec)
        else:
            rec.status = a.status
            if rec.item is not None:
                self.session(rec.session_id).intent.release(rec.item, rec.reserved_paise)

    def wait_approval(self, approval_id: str, timeout: float | None = None) -> str:
        a = self.approvals.get(approval_id)
        was = a.status
        status = self.approvals.wait(approval_id, timeout)
        if was == "pending" and status == "expired":
            self._after_resolution(a)
        return status

    def expire_approvals(self) -> None:
        for a in self.approvals.expire_stale():
            self._after_resolution(a)

    # -- misc -------------------------------------------------------------------

    def note(self, session_id: str, text: str) -> None:
        self.trail.append("agent.note", self.session(session_id).id, {"text": clip(text, 2000)})

    def end_session(self, session_id: str, summary: str = "") -> None:
        self.trail.append("session.ended", self.session(session_id).id, {"summary": clip(summary, 2000)})
        if self.trail.keystore is not None:
            self.trail.checkpoint()


# -- plain language ---------------------------------------------------------------------

_LISTED_KIND = {"payment": "money", "message": "message", "code": "code", "read": "read"}


def _describe_listed(tool: str, args: dict[str, Any], tp) -> str:
    from .universal import describe
    kind = _LISTED_KIND.get(tp.action_class, "other") if tp else "other"
    if tool == "read_document":
        return f"read the document {args.get('name', '')}"
    return describe(tool, args, kind)


def _headline(action: str, what: str) -> str:
    return {"allow": f"Allowed: your agent will {what}",
            "approve": f"Needs your OK: your agent wants to {what}",
            "deny": f"Stopped: your agent tried to {what}"}[action]
