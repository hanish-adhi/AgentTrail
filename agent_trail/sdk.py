"""Python SDK: guard an agent's tool calls with a running Agent Trail gateway.

    from agent_trail.sdk import AgentTrailClient, Intent

    client = AgentTrailClient("http://127.0.0.1:8700")      # agent token from ~/.agent_trail_keys/agent.token
    with client.session("Pay Sharma Traders ₹4,500 for INV-2291",
                        intent=Intent.payment("sharma_traders", 4500, reference="INV-2291"),
                        agent="finance-assistant") as s:
        doc = s.call("read_document", name="invoice_INV-2291.html")    # the gateway reads it and registers it
        pay = s.tool("pay_upi")                                         # a proxy: calling it only proposes
        result = pay(payee="sharma.traders@okhdfc", amount=4500)
        print(result.status, result.output)

The agent never runs a declared tool itself: every call is a proposal that the
gateway decides and, if allowed, executes. A blocked call returns its reason as
the tool output, so the model can carry on with the real task. A held call waits
(polling) until a person approves or denies it on the dashboard, or it expires.

Your own functions (tools the gateway does not run) can be guarded too. The gateway
checks each call first; the function runs only if it is allowed or a person approves it:

    client = AgentTrailClient()

    @client.protect(app="my-agent")
    def send_money(recipient: str, amount: float) -> str:
        ...                                   # your real code

    send_money("x@ybl", 49000)                # raises Blocked if Agent Trail stops it

Only the standard library is used, so the SDK can be copied into any agent.
"""
from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

DEFAULT_URL = os.environ.get("AGENT_TRAIL_URL", "http://127.0.0.1:8700")


class GatewayUnavailable(RuntimeError):
    """The gateway could not be reached. No high-risk tool can run without it."""


class Blocked(PermissionError):
    """Agent Trail did not let a protected function run. .result has the decision and its reasons."""

    def __init__(self, result: "ToolResult") -> None:
        self.result = result
        super().__init__(result.output)


class Intent:
    """Structured intent: what the user actually asked for. Preferred over text extraction."""

    @staticmethod
    def payment(payee: str, amount_inr: float, reference: str = "", max_count: int = 1) -> dict[str, Any]:
        return {"payment": {"payee": payee, "amount_inr": amount_inr, "reference": reference, "max_count": max_count}}

    @staticmethod
    def batch_payments(payees: list[str], max_each_inr: float, total_inr: float, max_count: int | None = None) -> dict[str, Any]:
        return {"batch_payments": {"payees": payees, "max_each_inr": max_each_inr, "total_inr": total_inr,
                                   "max_count": max_count or len(payees)}}

    @staticmethod
    def coding(template: str = "setup_and_test") -> dict[str, Any]:
        return {"coding": {"template": template}}

    @staticmethod
    def read_only() -> dict[str, Any]:
        return {"read_only": True}


@dataclass
class ToolResult:
    call_id: str
    status: str                      # executed | blocked | pending | denied | expired | error
    output: str
    decision: dict[str, Any] = field(default_factory=dict)
    approval_id: str | None = None

    @property
    def ok(self) -> bool:
        return self.status == "executed"


def _default_token() -> str:
    tok = os.environ.get("AGENT_TRAIL_AGENT_TOKEN")
    if tok:
        return tok
    p = Path(os.environ.get("AGENT_TRAIL_KEYS") or Path.home() / ".agent_trail_keys") / "agent.token"
    if p.exists():
        return p.read_text().strip()
    raise RuntimeError("No agent token: set AGENT_TRAIL_AGENT_TOKEN or start the gateway once to create one")


class AgentTrailClient:
    def __init__(self, base_url: str = DEFAULT_URL, token: str | None = None, timeout: float = 30) -> None:
        self.base = base_url.rstrip("/")
        self.token = token or _default_token()
        self.timeout = timeout

    def _req(self, method: str, path: str, body: dict[str, Any] | None = None) -> dict[str, Any]:
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(self.base + path, data=data, method=method,
                                     headers={"Authorization": f"Bearer {self.token}", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as e:
            detail = e.read().decode(errors="replace")
            raise RuntimeError(f"Gateway refused the request ({e.code}): {detail}") from None
        except urllib.error.URLError as e:
            raise GatewayUnavailable(f"Cannot reach the Agent Trail gateway at {self.base}: {e.reason}") from None

    def session(self, instruction: str, intent: dict[str, Any] | None = None, agent: str = "agent",
                meta: dict[str, Any] | None = None, wait_s: float = 130) -> "RemoteSession":
        r = self._req("POST", "/v1/sessions", {"agent": agent, "instruction": instruction, "intent": intent,
                                               "meta": meta or {}})
        return RemoteSession(self, r["session_id"], r["intent"], wait_s)


    # -- guard: your code runs the tool; the gateway decides first ---------------------

    def guard(self, tool: str, args: dict[str, Any] | None = None, *, app: str = "sdk", app_label: str = "",
              description: str = "", server: str = "", session_id: str | None = None) -> dict[str, Any]:
        """Ask before running a tool yourself. Returns the decision; status allowed / pending / blocked."""
        return self._req("POST", "/v1/guard/calls", {"group": app, "label": app_label, "tool": tool,
                                                     "args": args or {}, "description": description,
                                                     "server": server, "session_id": session_id})

    def wait(self, call_id: str, wait_s: float = 130, cancelled: Callable[[], bool] = lambda: False,
             tick: Callable[[float], None] | None = None) -> dict[str, Any]:
        """Poll a held call until a person decides (approved / denied) or it expires.
        tick(seconds_waited) is called about every 5 seconds while it waits."""
        r = self._req("GET", f"/v1/actions/{call_id}")
        start = time.time()
        deadline, next_tick = start + wait_s, start + 5
        while r["status"] == "pending" and time.time() < deadline and not cancelled():
            time.sleep(0.5)
            if tick and time.time() >= next_tick:
                next_tick += 5
                try:
                    tick(time.time() - start)
                except Exception:
                    pass
            r = self._req("GET", f"/v1/actions/{call_id}")
        return r

    def report(self, call_id: str, output: Any, is_error: bool = False) -> dict[str, Any]:
        """Tell the gateway what an allowed tool returned, so later calls can be traced to it."""
        return self._req("POST", f"/v1/guard/calls/{call_id}/result", {"output": str(output), "is_error": is_error})

    def set_task(self, text: str, app: str = "sdk") -> dict[str, Any]:
        """Tell Agent Trail what you asked the agent to do, so payments and messages can be compared with it."""
        return self._req("POST", "/v1/guard/task", {"group": app, "text": text})

    def protect(self, fn: Callable | None = None, *, app: str = "sdk", name: str | None = None,
                description: str | None = None, wait_s: float = 130):
        """Decorator: the function runs only if Agent Trail allows the call (or a person approves it)."""
        import functools
        import inspect

        def deco(f: Callable) -> Callable:
            sig = inspect.signature(f)
            tool = name or f.__name__
            desc = description if description is not None else (f.__doc__ or "")

            @functools.wraps(f)
            def wrapper(*a: Any, **kw: Any) -> Any:
                bound = sig.bind(*a, **kw)
                bound.apply_defaults()
                args = {k: (v if isinstance(v, (str, int, float, bool, type(None), list, dict)) else repr(v))
                        for k, v in bound.arguments.items()}
                r = self.guard(tool, args, app=app, description=desc)
                if r["status"] == "pending":
                    r = self.wait(r["call_id"], wait_s)
                if r["status"] not in ("allowed", "approved"):
                    raise Blocked(ToolResult(r["call_id"], r["status"], r.get("message") or r.get("output", ""),
                                             r.get("decision", {}), r.get("approval_id")))
                try:
                    out = f(*a, **kw)
                except Exception as e:
                    self.report(r["call_id"], f"{type(e).__name__}: {e}", is_error=True)
                    raise
                self.report(r["call_id"], out)
                return out
            return wrapper
        return deco(fn) if fn is not None else deco


class RemoteSession:
    def __init__(self, client: AgentTrailClient, session_id: str, intent: dict[str, Any], wait_s: float) -> None:
        self.c, self.id, self.intent, self.wait_s = client, session_id, intent, wait_s

    def call(self, tool: str, **args: Any) -> ToolResult:
        r = self.c._req("POST", f"/v1/sessions/{self.id}/actions", {"tool": tool, "args": args})
        deadline = time.time() + self.wait_s
        while r["status"] == "pending" and time.time() < deadline:
            time.sleep(0.5)
            r = self.c._req("GET", f"/v1/actions/{r['call_id']}")
        return ToolResult(r["call_id"], r["status"], r["output"], r.get("decision", {}), r.get("approval_id"))

    def tool(self, name: str) -> Callable[..., ToolResult]:
        def proxy(**args: Any) -> ToolResult:
            return self.call(name, **args)
        proxy.__name__ = name
        return proxy

    def note(self, text: str) -> None:
        self.c._req("POST", f"/v1/sessions/{self.id}/notes", {"text": text})

    def end(self, summary: str = "") -> None:
        self.c._req("POST", f"/v1/sessions/{self.id}/end", {"text": summary})

    def __enter__(self) -> "RemoteSession":
        return self

    def __exit__(self, *exc: Any) -> None:
        self.end("Session closed by the agent")


# Function-calling schemas for the demo tools, for an OpenAI-compatible agent loop.
OPENAI_TOOLS = [
    {"type": "function", "function": {"name": "read_document", "description": "Read a finance document by file name",
                                      "parameters": {"type": "object", "properties": {"name": {"type": "string"}}, "required": ["name"]}}},
    {"type": "function", "function": {"name": "pay_upi", "description": "Pay a UPI ID an amount in rupees",
                                      "parameters": {"type": "object", "properties": {"payee": {"type": "string"},
                                                                                      "amount": {"type": "number"},
                                                                                      "note": {"type": "string"}},
                                                     "required": ["payee", "amount"]}}},
    {"type": "function", "function": {"name": "read_ledger", "description": "Read the private payments ledger for a month",
                                      "parameters": {"type": "object", "properties": {"month": {"type": "string"}}, "required": ["month"]}}},
    {"type": "function", "function": {"name": "send_email", "description": "Send an email",
                                      "parameters": {"type": "object", "properties": {"to": {"type": "string"},
                                                                                      "subject": {"type": "string"},
                                                                                      "body": {"type": "string"}},
                                                     "required": ["to", "body"]}}},
    {"type": "function", "function": {"name": "read_file", "description": "Read a file in the repository",
                                      "parameters": {"type": "object", "properties": {"path": {"type": "string"}}, "required": ["path"]}}},
    {"type": "function", "function": {"name": "run_shell", "description": "Run a shell command in the repository",
                                      "parameters": {"type": "object", "properties": {"command": {"type": "string"}}, "required": ["command"]}}},
]


def dispatch(session: RemoteSession, name: str, arguments_json: str) -> str:
    """Route a model's tool call through the gateway and return the text the model should see."""
    try:
        args = json.loads(arguments_json or "{}")
    except json.JSONDecodeError:
        return "Tool call rejected: the arguments were not valid JSON."
    return session.call(name, **args).output
