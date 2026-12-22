"""Human-in-the-loop approvals. A held call waits here until a person approves
or denies it, or until it times out — which counts as a denial (fail closed)."""
from __future__ import annotations

import itertools
import threading
import time
from dataclasses import dataclass, field
from typing import Any

_ids = itertools.count(1)


@dataclass
class Approval:
    id: str
    session_id: str
    call_id: str
    tool: str
    args: dict[str, Any]
    decision: dict[str, Any]
    created: float
    expires: float
    status: str = "pending"  # pending | approved | denied | expired
    by: str = ""
    resolved: float | None = None
    agent: str = ""
    goal: str = ""
    args_sha256: str = ""   # the approval is bound to these exact arguments
    _cond: threading.Condition = field(default_factory=threading.Condition, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id, "session_id": self.session_id, "call_id": self.call_id, "tool": self.tool,
            "args": self.args, "decision": self.decision, "created": self.created, "expires": self.expires,
            "status": self.status, "by": self.by, "resolved": self.resolved,
            "agent": self.agent, "goal": self.goal, "args_sha256": self.args_sha256,
            "seconds_left": max(0, round(self.expires - time.time())) if self.status == "pending" else 0,
        }


class ApprovalQueue:
    def __init__(self) -> None:
        self._items: dict[str, Approval] = {}
        self._lock = threading.Lock()

    def create(self, session_id: str, call_id: str, tool: str, args: dict[str, Any], decision: dict[str, Any],
               timeout_s: float, agent: str = "", goal: str = "", args_sha256: str = "") -> Approval:
        now = time.time()
        a = Approval(f"apr{next(_ids)}", session_id, call_id, tool, args, decision, now, now + timeout_s,
                     agent=agent, goal=goal, args_sha256=args_sha256)
        with self._lock:
            self._items[a.id] = a
        return a

    def get(self, approval_id: str) -> Approval | None:
        return self._items.get(approval_id)

    def list(self, status: str | None = None) -> list[Approval]:
        self.expire_stale()
        items = sorted(self._items.values(), key=lambda a: a.created, reverse=True)
        return [a for a in items if status in (None, a.status)]

    def resolve(self, approval_id: str, outcome: str, by: str = "") -> Approval:
        if outcome not in ("approved", "denied", "expired"):
            raise ValueError("outcome must be approved, denied or expired")
        a = self._items.get(approval_id)
        if a is None:
            raise KeyError(approval_id)
        with a._cond:
            if a.status != "pending":
                return a
            a.status, a.by, a.resolved = outcome, by, time.time()
            a._cond.notify_all()
        return a

    def wait(self, approval_id: str, timeout: float | None = None) -> str:
        """Block until resolved, or until `timeout` seconds pass (status stays pending)."""
        a = self._items.get(approval_id)
        if a is None:
            raise KeyError(approval_id)
        deadline = time.time() + (timeout if timeout is not None else max(0.0, a.expires - time.time()))
        with a._cond:
            while a.status == "pending":
                remaining = min(deadline, a.expires) - time.time()
                if remaining <= 0:
                    break
                a._cond.wait(remaining)
        if a.status == "pending" and time.time() >= a.expires:
            self.resolve(approval_id, "expired", by="timeout")
        return a.status

    def expire_stale(self) -> list[Approval]:
        now = time.time()
        expired = []
        for a in list(self._items.values()):
            if a.status == "pending" and now >= a.expires:
                expired.append(self.resolve(a.id, "expired", by="timeout"))
        return expired
