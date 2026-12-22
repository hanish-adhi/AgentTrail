"""AgentSession: an agent's side of a session, run in the same process as the gateway.

    session = AgentSession(gateway, agent="finance-assistant", goal=user_message,
                           intent={"payment": {"payee": "sharma_traders", "amount_inr": 4500}})
    outcome = session.call("pay_upi", payee="sharma.traders@okhdfc", amount=4500)

The agent only proposes. The gateway decides and, if allowed, runs the tool itself.
A held call waits for a person; `outcome.output` is what the agent should see next.
For agents in another process, use agent_trail.sdk.AgentTrailClient (same API, over HTTP).
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Any

from .gateway import Gateway


@dataclass
class Outcome:
    status: str  # executed | blocked | denied | expired | pending | error
    output: str
    decision: dict[str, Any] = field(default_factory=dict)
    call_id: str = ""
    first_status: str = ""  # the gateway's decision before any human: allowed | pending | blocked


class AgentSession:
    def __init__(self, gateway: Gateway, agent: str, goal: str, meta: dict[str, Any] | None = None,
                 approval_timeout: float | None = None, intent: dict[str, Any] | None = None,
                 wait_for_approval: bool = True) -> None:
        self.g = gateway
        self.id = gateway.start_session(agent, goal, meta, intent).id
        self.approval_timeout = approval_timeout
        self.wait_for_approval = wait_for_approval

    def note(self, text: str) -> None:
        self.g.note(self.id, text)

    def call(self, tool: str, **args: Any) -> Outcome:
        r = self.g.act(self.id, tool, args)
        first = {"executed": "allowed", "error": "allowed"}.get(r.status, r.status)
        if r.status == "pending" and self.wait_for_approval:
            self.g.wait_approval(r.approval_id, self.approval_timeout)
            deadline = time.time() + 5
            while (r := self.g.result(r.call_id)).status == "pending" and time.time() < deadline:
                time.sleep(0.01)
        return Outcome(r.status, r.output, r.decision, r.call_id, first)

    def run(self, tool: str, args: dict[str, Any], *_ignored: Any, **_kw: Any) -> Outcome:
        """Older signature; the executor argument is ignored because only the gateway runs tools."""
        return self.call(tool, **args)

    def end(self, summary: str = "") -> None:
        self.g.end_session(self.id, summary)
