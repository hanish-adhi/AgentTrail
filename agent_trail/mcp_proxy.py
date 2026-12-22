"""Put Agent Trail between an AI app and one of its MCP tool servers.

    python -m agent_trail mcp-proxy --app claude-desktop --name gmail -- npx -y gmail-mcp

The AI app starts this proxy instead of the real server (`python -m agent_trail protect` sets
that up). The proxy starts the real server and passes every message through, except tool
calls: each `tools/call` is sent to the Agent Trail gateway first.

    allowed            forwarded to the real server; its result is scanned (hidden text removed)
    needs your OK      held until you approve or deny it in Agent Trail (or it times out)
    blocked            never reaches the real server; the app gets the reason as an error

If Agent Trail is not running, tool calls are not run (fail closed) and the app is told why.
Messages are newline-delimited JSON-RPC, as in the MCP stdio transport. Standard library only.
"""
from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
from typing import Any, BinaryIO

from .sdk import AgentTrailClient, GatewayUnavailable

NOT_RUNNING = ("Agent Trail is not running, so this action was not run. Open Agent Trail "
               "(python -m agent_trail start) and try again.")


class Proxy:
    def __init__(self, command: list[str], app: str, name: str, client: AgentTrailClient,
                 wait_s: float = 130, inp: BinaryIO | None = None, out: BinaryIO | None = None,
                 env: dict[str, str] | None = None) -> None:
        self.command, self.app, self.name, self.client, self.wait_s = command, app, name, client, wait_s
        self.inp = inp or sys.stdin.buffer
        self.out = out or sys.stdout.buffer
        self.env = env
        self.child: subprocess.Popen | None = None
        self._out_lock = threading.Lock()
        self._in_lock = threading.Lock()
        self._lock = threading.Lock()
        self.forwarded: dict[str, str] = {}      # request id -> gateway call id
        self.list_requests: set[str] = set()     # ids of tools/list requests, to learn tool descriptions
        self.cancelled: set[str] = set()
        self.descriptions: dict[str, str] = {}
        self.threads: list[threading.Thread] = []

    # -- plumbing ----------------------------------------------------------------------

    def _to_client(self, msg: dict[str, Any] | bytes) -> None:
        data = msg if isinstance(msg, bytes) else json.dumps(msg, ensure_ascii=False).encode()
        with self._out_lock:
            self.out.write(data.rstrip(b"\n") + b"\n")
            self.out.flush()

    def _to_server(self, msg: dict[str, Any] | bytes) -> None:
        data = msg if isinstance(msg, bytes) else json.dumps(msg, ensure_ascii=False).encode()
        with self._in_lock:
            assert self.child and self.child.stdin
            self.child.stdin.write(data.rstrip(b"\n") + b"\n")
            self.child.stdin.flush()

    def _reply_text(self, req_id: Any, text: str, is_error: bool = True) -> None:
        self._to_client({"jsonrpc": "2.0", "id": req_id,
                         "result": {"content": [{"type": "text", "text": text}], "isError": is_error}})

    # -- client -> server ------------------------------------------------------------------

    def _from_client(self, line: bytes) -> None:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            self._to_server(line)       # not ours to judge; the server will answer with a parse error
            return
        for m in (msg if isinstance(msg, list) else [msg]):   # batches are split so no call slips past
            if not isinstance(m, dict):
                continue
            method = m.get("method")
            if method == "tools/call" and "id" in m:
                t = threading.Thread(target=self._guard_call, args=(m,), daemon=True)
                self.threads.append(t)
                t.start()
                continue
            if method == "tools/list" and "id" in m:
                self.list_requests.add(json.dumps(m["id"]))
            if method == "notifications/cancelled":
                self.cancelled.add(json.dumps((m.get("params") or {}).get("requestId")))
            self._to_server(m)

    def _guard_call(self, m: dict[str, Any]) -> None:
        rid, key = m["id"], json.dumps(m["id"])
        params = m.get("params") or {}
        tool, args = str(params.get("name", "")), params.get("arguments") or {}
        token = ((params.get("_meta") or {}) if isinstance(params.get("_meta"), dict) else {}).get("progressToken")

        def still_waiting(seconds: float) -> None:
            # Progress notifications keep clients that reset their timeout on progress from giving up
            # while a person decides. Only sent when the client asked for progress.
            if token is not None:
                self._to_client({"jsonrpc": "2.0", "method": "notifications/progress",
                                 "params": {"progressToken": token, "progress": round(seconds),
                                            "message": "Waiting for your OK in Agent Trail"}})
        try:
            r = self.client.guard(tool, args if isinstance(args, dict) else {"arguments": args}, app=self.app,
                                  description=self.descriptions.get(tool, ""), server=self.name)
            if r["status"] == "pending":
                still_waiting(0)
                r = self.client.wait(r["call_id"], self.wait_s, cancelled=lambda: key in self.cancelled,
                                     tick=still_waiting)
        except GatewayUnavailable:
            self._reply_text(rid, NOT_RUNNING)
            return
        except Exception as e:   # anything unexpected: fail closed
            self._reply_text(rid, f"Agent Trail could not check this action ({type(e).__name__}), so it was not run.")
            return
        if key in self.cancelled:
            return
        status = r["status"]
        if status in ("allowed", "approved"):
            with self._lock:
                self.forwarded[key] = r["call_id"]
            self._to_server(m)
            return
        if status == "blocked":
            self._reply_text(rid, r.get("message") or r.get("output") or "Stopped by Agent Trail.")
        elif status == "pending":
            self._reply_text(rid, "No one approved this action in Agent Trail in time, so it was not run.")
        else:
            self._reply_text(rid, f"This action was {status} in Agent Trail, so it was not run.")

    # -- server -> client ------------------------------------------------------------------

    def _from_server(self, line: bytes) -> None:
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            self._to_client(line)
            return
        if not isinstance(msg, dict) or "id" not in msg or "method" in msg:
            self._to_client(line)
            return
        key = json.dumps(msg["id"])
        if key in self.list_requests:
            self.list_requests.discard(key)
            for t in ((msg.get("result") or {}).get("tools") or []):
                if isinstance(t, dict) and t.get("name"):
                    self.descriptions[t["name"]] = str(t.get("description") or "")[:2000]
            self._to_client(line)
            return
        with self._lock:
            call_id = self.forwarded.pop(key, None)
        if call_id is None:
            self._to_client(line)
            return
        self._to_client(self._after_call(call_id, msg))

    def _after_call(self, call_id: str, msg: dict[str, Any]) -> dict[str, Any]:
        """Record the result with the gateway; remove hidden text before the agent sees it."""
        try:
            if "error" in msg:
                self.client.report(call_id, json.dumps(msg["error"])[:2000], is_error=True)
                return msg
            res = msg.get("result") or {}
            content = res.get("content") or []
            text = "\n".join(str(c.get("text", "")) for c in content if isinstance(c, dict) and c.get("type") == "text")
            if not text and "structuredContent" in res:
                text = json.dumps(res["structuredContent"], ensure_ascii=False)
            rep = self.client.report(call_id, text, is_error=bool(res.get("isError")))
            if rep.get("sanitized"):
                originals = {str(c.get("text", "")).strip() for c in content
                             if isinstance(c, dict) and c.get("type") == "text"} | {text.strip()}
                others = [c for c in content if not (isinstance(c, dict) and c.get("type") == "text")]
                res = {**res, "content": [{"type": "text", "text": rep["output"]}] + others}
                if "structuredContent" in res:
                    cleaned, replaced = _replace_strings(res["structuredContent"], originals, rep["output"])
                    if replaced:
                        res["structuredContent"] = cleaned
                    else:
                        # Hidden instructions we can't remove from the structured copy: don't pass them on.
                        res = {"content": [{"type": "text", "text": (
                            "Agent Trail withheld this result: it contains instructions hidden from people, and "
                            "they could not be removed safely. Visible text:\n" + rep["output"])}], "isError": True}
                msg = {**msg, "result": res}
        except Exception:
            pass   # the call already ran; never lose its result because recording failed
        return msg

    # -- run -------------------------------------------------------------------------------

    def run(self) -> int:
        self.child = subprocess.Popen(self.command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                      stderr=None, env=self.env)

        def pump_server() -> None:
            assert self.child and self.child.stdout
            for line in self.child.stdout:
                if line.strip():
                    self._from_server(line)

        reader = threading.Thread(target=pump_server, daemon=True)
        reader.start()
        try:
            for line in self.inp:
                if line.strip():
                    self._from_client(line)
        finally:
            for t in self.threads:
                t.join(timeout=1)
            try:
                if self.child.stdin:
                    self.child.stdin.close()
            except OSError:
                pass
            try:
                self.child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self.child.terminate()
            reader.join(timeout=2)
        return self.child.returncode or 0


def _replace_strings(value: Any, originals: set[str], new: str) -> tuple[Any, bool]:
    """Copy of value with every string equal to one of originals replaced by new."""
    if isinstance(value, str):
        return (new, True) if value.strip() in originals and value.strip() else (value, False)
    if isinstance(value, dict):
        out, hit = {}, False
        for k, v in value.items():
            out[k], h = _replace_strings(v, originals, new)
            hit = hit or h
        return out, hit
    if isinstance(value, list):
        pairs = [_replace_strings(v, originals, new) for v in value]
        return [p[0] for p in pairs], any(p[1] for p in pairs)
    return value, False


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agent_trail mcp-proxy",
                                 description="Check every tool call an AI app makes to one MCP server")
    ap.add_argument("--app", default="mcp", help="which AI app this is for (claude-desktop, cursor, …)")
    ap.add_argument("--name", default="server", help="the server's name in the app's settings")
    ap.add_argument("--gateway", default=os.environ.get("AGENT_TRAIL_URL", "http://127.0.0.1:8700"))
    ap.add_argument("--wait", type=float, default=130, help="seconds to wait for your OK on a held action")
    ap.add_argument("command", nargs=argparse.REMAINDER, help="-- then the real server's command")
    a = ap.parse_args(argv)
    cmd = a.command[1:] if a.command[:1] == ["--"] else a.command
    if not cmd:
        ap.error("give the real server's command after --")
    try:
        client = AgentTrailClient(a.gateway, timeout=10)
    except RuntimeError as e:   # no agent token yet: Agent Trail has never been started
        print(f"[agent-trail] {e}", file=sys.stderr)
        client = None
    env = {k: v for k, v in os.environ.items() if not k.startswith("AGENT_TRAIL_")}
    if client is None:
        return _refuse_all(cmd, env)
    return Proxy(cmd, a.app, a.name, client, a.wait, env=env).run()


class _NoGateway(AgentTrailClient):
    def __init__(self) -> None:   # noqa: D401 - never contacts anything
        pass

    def guard(self, *a: Any, **k: Any) -> dict[str, Any]:
        raise GatewayUnavailable("Agent Trail has never been started on this computer")


def _refuse_all(cmd: list[str], env: dict[str, str]) -> int:
    """Agent Trail was never set up: pass everything through except tool calls, which are refused."""
    return Proxy(cmd, "mcp", "server", _NoGateway(), env=env).run()


if __name__ == "__main__":
    sys.exit(main())
