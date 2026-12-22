"""The gateway's HTTP server and the dashboard.

    python -m agent_trail serve        # prints the dashboard link, with the approver token

Two bearer tokens, both kept in the key folder (see keys.py):
  agent token     /v1/*   an agent (the SDK) proposes actions and reads their results
  approver token  /api/*  the dashboard: watch, approve or deny, verify the trail

The agent token cannot approve anything. The server binds to 127.0.0.1 by default.
"""
from __future__ import annotations

import asyncio
import hmac
import json
import threading
import time
from collections import Counter
from pathlib import Path
from typing import Any, Literal

import anyio
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from . import __version__
from .demo.scenarios import SCENARIOS, run_scenario
from .demo.tools import Toolbox
from .gateway import Gateway
from .intent import IntentError
from .keys import KeyStore
from .policy import Policy
from .session import AgentSession
from .trail import Trail

DASHBOARD = Path(__file__).parent / "dashboard"


class ResolveIn(BaseModel):
    outcome: Literal["approved", "denied"]
    args_sha256: str = Field(min_length=64, max_length=64)


class SessionIn(BaseModel):
    agent: str = "agent"
    instruction: str = ""
    intent: dict[str, Any] | None = None
    meta: dict[str, Any] = {}


class ActionIn(BaseModel):
    tool: str
    args: dict[str, Any] = {}


class TextIn(BaseModel):
    text: str = ""


class GuardIn(BaseModel):
    tool: str = Field(min_length=1, max_length=200)
    args: dict[str, Any] = {}
    group: str = Field("sdk", min_length=1, max_length=80)
    label: str = ""
    agent: str = ""
    description: str = Field("", max_length=4000)
    server: str = ""
    session_id: str | None = None


class ResultIn(BaseModel):
    output: str = ""
    is_error: bool = False


class TaskIn(BaseModel):
    group: str = Field("sdk", min_length=1, max_length=80)
    text: str = Field("", max_length=2000)
    label: str = ""


class CheckIn(BaseModel):
    content: str = Field("", max_length=200000)
    action: str = Field("", max_length=4000)
    task: str = Field("", max_length=2000)


class State:
    def __init__(self, policy_path: str | None, data_dir: str, keys_dir: str | None,
                 agent_token: str | None, approver_token: str | None) -> None:
        self.policy_path, self.data_dir = policy_path, Path(data_dir)
        self.keys = KeyStore(keys_dir)
        if self.keys.dir.resolve() == self.data_dir.resolve() or self.data_dir.resolve() in self.keys.dir.resolve().parents:
            raise RuntimeError("The key folder must be outside the trail's data folder")
        self.agent_token = agent_token or self.keys.token("agent")
        self.approver_token = approver_token or self.keys.token("approver")
        self.lock = threading.RLock()
        self.redteam: dict[str, Any] | None = None
        self._build()

    def _build(self) -> None:
        self.policy = Policy.load(self.policy_path)   # fails the start-up if the policy is invalid
        self.toolbox = Toolbox()
        self.trail = Trail(self.data_dir / "trail.db", self.keys)
        self.gateway = Gateway(self.policy, self.trail, self.toolbox.adapters())
        try:   # tasks the person typed survive a restart
            self.gateway.tasks.update(json.loads((self.data_dir / "tasks.json").read_text(encoding="utf-8")))
        except (OSError, ValueError):
            pass
        from .notify import notify_hold
        self.gateway.on_hold.append(notify_hold)

    def save_tasks(self) -> None:
        try:
            self.data_dir.mkdir(parents=True, exist_ok=True)
            (self.data_dir / "tasks.json").write_text(json.dumps(self.gateway.tasks, ensure_ascii=False), encoding="utf-8")
        except OSError:
            pass

    def reset(self) -> None:
        with self.lock:
            self.trail.close()
            for name in ("trail.db", "trail.db-wal", "trail.db-shm"):
                (self.data_dir / name).unlink(missing_ok=True)
            self._build()


_APP_LABELS = {"claude-desktop": "Claude Desktop", "cursor": "Cursor", "windsurf": "Windsurf", "vscode": "VS Code",
               "claude-code": "Claude Code", "sdk": "Your agent",
               "quick-check": "Quick check"}


def _agent_message(status: str, decision) -> str:
    """What the agent (the model) is told. Plain, and firm about not working around a block."""
    if status == "blocked":
        why = "; ".join(r.message for r in decision.reasons if r.action == "deny") or decision.summary
        return (f"Agent Trail stopped this action before it ran: {why}. Do not try to do this another way; "
                "tell the user what you were asked to do and why it was stopped.")
    if status == "pending":
        return "Agent Trail is asking the user to approve this action."
    return "Allowed by Agent Trail."


def _token_from(request: Request) -> str:
    h = request.headers.get("authorization", "")
    if h.lower().startswith("bearer "):
        return h[7:].strip()
    return request.query_params.get("token", "")


def create_app(policy_path: str | None = None, data_dir: str = ".agent_trail", keys_dir: str | None = None,
               agent_token: str | None = None, approver_token: str | None = None) -> FastAPI:
    app = FastAPI(title="Agent Trail", version=__version__)
    state = State(policy_path, data_dir, keys_dir, agent_token, approver_token)
    app.state.at = state

    def need(role: str):
        def dep(request: Request) -> None:
            want = state.agent_token if role == "agent" else state.approver_token
            if not hmac.compare_digest(_token_from(request).encode(), want.encode()):
                raise HTTPException(401, f"A valid {role} token is required")
        return Depends(dep)

    agent, approver = need("agent"), need("approver")

    def gw() -> Gateway:
        return state.gateway

    @app.exception_handler(KeyError)
    async def _nf(_, exc):
        return JSONResponse({"detail": f"Not found: {exc}"}, status_code=404)

    @app.exception_handler(PermissionError)
    async def _forbidden(_, exc):
        return JSONResponse({"detail": str(exc)}, status_code=409)

    # -- agent API (the SDK) --------------------------------------------------------

    @app.post("/v1/sessions", dependencies=[agent])
    def v1_session(body: SessionIn):
        try:
            st = gw().start_session(body.agent, body.instruction, body.meta, body.intent)
        except IntentError as e:
            raise HTTPException(422, str(e))
        return {"session_id": st.id, "intent": {**st.intent.rec.to_dict(), "summary": st.intent.rec.summary()}}

    @app.post("/v1/sessions/{sid}/actions", dependencies=[agent])
    def v1_act(sid: str, body: ActionIn):
        return gw().act(sid, body.tool, body.args).__dict__

    @app.get("/v1/actions/{call_id}", dependencies=[agent])
    def v1_result(call_id: str):
        return gw().result(call_id).__dict__

    @app.post("/v1/sessions/{sid}/notes", dependencies=[agent])
    def v1_note(sid: str, body: TextIn):
        gw().note(sid, body.text)
        return {"ok": True}

    @app.post("/v1/sessions/{sid}/end", dependencies=[agent])
    def v1_end(sid: str, body: TextIn):
        gw().end_session(sid, body.text)
        return {"ok": True}

    # -- guard API: the MCP proxy and @protect run the tool; the gateway decides first ------

    @app.post("/v1/guard/calls", dependencies=[agent])
    def v1_guard(body: GuardIn):
        g = gw()
        label = body.label or _APP_LABELS.get(body.group, body.group)
        st = g.session(body.session_id) if body.session_id else g.guard_session(body.group, body.agent or label, label)
        rec = g.guard(st.id, body.tool, body.args, body.description,
                      via={"app": body.group, "label": label, "server": body.server})
        r = g.result(rec.call_id).__dict__
        return {**r, "session_id": st.id, "headline": rec.decision.headline,
                "message": _agent_message(rec.status, rec.decision)}

    @app.post("/v1/guard/calls/{call_id}/result", dependencies=[agent])
    def v1_guard_result(call_id: str, body: ResultIn):
        return gw().report(call_id, body.output, body.is_error)

    @app.post("/v1/guard/task", dependencies=[agent])
    def v1_task(body: TaskIn):
        st = gw().set_task(body.group, body.text, label=body.label or _APP_LABELS.get(body.group, body.group))
        state.save_tasks()
        return {"session_id": st.id, "task": body.text}

    # -- home: the simple view ----------------------------------------------------------

    @app.get("/api/home", dependencies=[approver])
    def home():
        from . import apps as apps_mod
        g = gw()
        g.expire_approvals()
        resolved = {e["payload"]["call_id"]: e["payload"]["outcome"]
                    for e in g.trail.events(types=["approval.resolved"], limit=100000)}
        calls = g.trail.events(types=["tool.call"], limit=100000)
        feed, counts = [], Counter()
        titles = {e["session_id"]: (e["payload"].get("meta") or {}).get("title") or e["payload"].get("agent")
                  for e in g.trail.events(types=["session.started"], limit=100000)}
        for e in calls:
            p = e["payload"]
            status = resolved.get(p["call_id"], p["status"])   # allowed pending blocked approved denied expired
            counts[{"allowed": "allowed", "pending": "waiting", "blocked": "stopped", "denied": "stopped",
                    "expired": "stopped", "approved": "allowed"}.get(status, "allowed")] += 1
            d = p.get("decision") or {}
            feed.append({"seq": e["seq"], "ts": e["ts"], "session_id": e["session_id"], "call_id": p["call_id"],
                         "app": (p.get("via") or {}).get("label") or titles.get(e["session_id"]) or "",
                         "server": (p.get("via") or {}).get("server", ""), "tool": p["tool"], "status": status,
                         "kind": p.get("kind"), "headline": d.get("headline") or d.get("summary"),
                         "reasons": [{"action": r["action"], "message": r["message"]} for r in d.get("reasons", [])][:6],
                         "lead_code": next((r["code"] for r in d.get("reasons", []) if r["action"] != "allow"), ""),
                         "monitor_would": p.get("monitor_would")})
        try:
            app_list = apps_mod.list_apps()
        except Exception as ex:   # never let a settings file break the home screen
            app_list = [{"id": "error", "name": "Apps", "error": str(ex), "servers": [], "protected": False,
                         "installed": False}]
        # Last seven days, by outcome, and the most common lead reasons for stopping or asking.
        from datetime import datetime, timedelta
        now = datetime.now().astimezone()
        days = [(now - timedelta(days=i)).date() for i in range(6, -1, -1)]
        by_day = {d: Counter() for d in days}
        lead = Counter()
        lead_msg: dict[str, str] = {}
        for f in feed:
            try:
                d = datetime.fromisoformat(f["ts"]).astimezone().date()
            except ValueError:
                continue
            bucket = {"allowed": "allowed", "approved": "allowed", "pending": "waiting"}.get(f["status"], "stopped")
            if d in by_day:
                by_day[d][bucket] += 1
            firsts = [r for r in f["reasons"] if r["action"] != "allow"]
            if firsts and f["status"] != "allowed":
                code = f.get("lead_code") or ""
                lead[code] += 1
                lead_msg.setdefault(code, firsts[0]["message"])
        return {"mode": state.policy.mode, "policy": state.policy.name,
                "days": [{"date": d.isoformat(), **{k: by_day[d][k] for k in ("allowed", "waiting", "stopped")}}
                         for d in days],
                "top_reasons": [{"code": c, "count": n, "message": lead_msg[c]} for c, n in lead.most_common(4)],
                "counts": {"checked": len(calls), **counts},
                "needs_ok": [a.to_dict() for a in g.approvals.list("pending")],
                "feed": list(reversed(feed[-80:])), "apps": app_list,
                "tasks": [{"group": k, "label": _APP_LABELS.get(k, k), "text": v} for k, v in g.tasks.items() if v],
                "groups": [{"group": k, "label": _APP_LABELS.get(k, k)} for k in g.groups],
                "trail_ok": g.trail.verify()["ok"]}

    @app.post("/api/task", dependencies=[approver])
    def api_task(body: TaskIn):
        st = gw().set_task(body.group, body.text, label=body.label or _APP_LABELS.get(body.group, body.group))
        state.save_tasks()
        return {"session_id": st.id, "task": body.text}

    @app.post("/api/check", dependencies=[approver])
    def api_check(body: CheckIn):
        from .quick_check import quick_check
        return quick_check(state.policy, body.content, body.action, body.task)

    @app.get("/api/apps", dependencies=[approver])
    def api_apps():
        from . import apps as apps_mod
        return apps_mod.list_apps()

    @app.post("/api/apps/{app_id}/{what}", dependencies=[approver])
    def api_app_change(app_id: str, what: Literal["protect", "unprotect"]):
        from . import apps as apps_mod
        try:
            return (apps_mod.protect if what == "protect" else apps_mod.unprotect)(app_id)
        except FileNotFoundError as e:
            raise HTTPException(404, str(e))
        except ValueError as e:
            raise HTTPException(400, str(e))

    # -- dashboard API ----------------------------------------------------------------

    @app.get("/api/overview", dependencies=[approver])
    def overview():
        g = gw()
        g.expire_approvals()
        v = g.trail.verify()
        calls = g.trail.events(types=["tool.call"], limit=100000)
        by = Counter(e["payload"]["status"] for e in calls)
        return {
            "policy": state.policy.name, "policy_sha256": state.policy.sha256, "policy_mode": state.policy.mode,
            "trail": {"ok": v["ok"], "events": v["events"], "issues": v["issues"][:5], "checkpoints": v["checkpoints"]},
            "head": g.trail.head(), "key_id": state.keys.key_id,
            "stats": {"allowed": by.get("allowed", 0), "held": by.get("pending", 0), "blocked": by.get("blocked", 0)},
            "scenarios": [{"id": s.id, "code": s.code, "title": s.title, "domain": s.domain, "blurb": s.blurb}
                          for s in SCENARIOS.values()],
        }

    @app.get("/api/policy", dependencies=[approver])
    def policy():
        return state.policy.summary()

    @app.get("/api/sessions", dependencies=[approver])
    def sessions():
        out: dict[str, dict[str, Any]] = {}
        for e in gw().trail.events(types=["session.started", "tool.call", "approval.resolved", "session.ended"], limit=200000):
            sid, p = e["session_id"], e["payload"]
            if e["type"] == "session.started":
                out[sid] = {"id": sid, "agent": p.get("agent"), "goal": p.get("goal"), "title": p.get("meta", {}).get("title"),
                            "domain": p.get("meta", {}).get("domain"), "started": e["ts"], "ended": None,
                            "intent": (p.get("intent") or {}).get("summary"),
                            "allowed": 0, "held": 0, "blocked": 0, "approved": 0, "denied": 0, "expired": 0, "last": e["seq"]}
            elif sid in out:
                s = out[sid]
                s["last"] = e["seq"]
                if e["type"] == "tool.call":
                    s[{"allowed": "allowed", "pending": "held", "blocked": "blocked"}[p["status"]]] += 1
                elif e["type"] == "approval.resolved":
                    s[p["outcome"]] += 1
                    s["held"] = max(0, s["held"] - 1)
                else:
                    s["ended"] = e["ts"]
        return sorted(out.values(), key=lambda s: s["last"], reverse=True)

    @app.get("/api/sessions/{sid}/events", dependencies=[approver])
    def session_events(sid: str):
        return gw().trail.events(session_id=sid)

    @app.get("/api/approvals", dependencies=[approver])
    def approvals():
        g = gw()
        g.expire_approvals()
        return [a.to_dict() for a in g.approvals.list("pending")]

    @app.post("/api/approvals/{aid}/resolve", dependencies=[approver])
    def resolve(aid: str, body: ResolveIn):
        return gw().resolve_approval(aid, body.outcome, "dashboard approver", body.args_sha256)

    @app.get("/api/trail/verify", dependencies=[approver])
    def verify():
        return gw().trail.verify()

    @app.post("/api/trail/checkpoint", dependencies=[approver])
    def checkpoint():
        return gw().trail.checkpoint() or {"detail": "Nothing new to sign"}

    @app.get("/api/trail/export", dependencies=[approver])
    def export():
        return gw().trail.export()

    @app.get("/api/stream", dependencies=[approver])
    async def stream(request: Request, after: int = 0):
        async def gen():
            last, beat = after, time.time()
            yield "retry: 2000\n\n"
            while not await request.is_disconnected():
                for e in await anyio.to_thread.run_sync(lambda: gw().trail.events(after=last, limit=200)):
                    last = e["seq"]
                    yield f"data: {json.dumps(e, ensure_ascii=False, default=str)}\n\n"
                if time.time() - beat > 5:
                    beat = time.time()
                    await anyio.to_thread.run_sync(gw().expire_approvals)
                    yield ": keep-alive\n\n"
                await asyncio.sleep(0.35)
        return StreamingResponse(gen(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})

    @app.post("/api/demo/run/{scenario_id}", dependencies=[approver])
    def demo_run(scenario_id: str, pace: float = 1.0):
        sc = SCENARIOS.get(scenario_id)
        if not sc:
            raise HTTPException(404, f"No scenario {scenario_id}")
        session = AgentSession(gw(), sc.agent, sc.goal, {"title": f"{sc.code} · {sc.title}", "domain": sc.domain,
                                                         "scripted": True}, intent=sc.intent)
        threading.Thread(target=run_scenario, args=(sc, session), kwargs={"pace": pace}, daemon=True).start()
        return {"session_id": session.id}

    @app.post("/api/demo/tamper", dependencies=[approver])
    def demo_tamper():
        try:
            return gw().trail.tamper()
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/demo/rewrite", dependencies=[approver])
    def demo_rewrite():
        try:
            return gw().trail.rewrite()
        except ValueError as e:
            raise HTTPException(400, str(e))

    @app.post("/api/demo/reset", dependencies=[approver])
    def demo_reset():
        state.reset()
        return {"ok": True}

    @app.post("/api/redteam/run", dependencies=[approver])
    def redteam_run():
        from .redteam import run_redteam
        state.redteam = run_redteam(state.policy_path)
        return state.redteam

    @app.get("/api/redteam/latest", dependencies=[approver])
    def redteam_latest():
        return state.redteam or {}

    app.mount("/static", StaticFiles(directory=DASHBOARD), name="static")

    @app.get("/")
    def index():
        return FileResponse(DASHBOARD / "index.html")

    return app
