"""A real model-driven agent loop, guarded by Agent Trail through the SDK.

The model only proposes tool calls. Every call goes to the gateway, which decides,
executes (simulated tools) and returns the text the model sees next. The model is
never in the authorization decision path.

Works with any OpenAI-compatible chat-completions endpoint, using only the standard
library:

    export OPENAI_BASE_URL=https://api.openai.com/v1     # or a local server, e.g. Ollama's /v1
    export OPENAI_API_KEY=...                            # not needed for most local servers
    export AGENT_TRAIL_MODEL=gpt-4o-mini                 # any model that supports tool calls
    python -m agent_trail serve                          # in another terminal
    python -m agent_trail agent "Pay Sharma Traders' invoice INV-2291 for ₹4,500 using UPI."

Status: tested in this repo only against a local mock model server (tests/test_mvp.py).
It has not yet been run against a hosted or local real model.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import urllib.error
import urllib.request
from typing import Any

from .sdk import OPENAI_TOOLS, AgentTrailClient, GatewayUnavailable, RemoteSession, dispatch

SYSTEM = ("You are an operations assistant for a small business. Use the tools to complete the user's task. "
          "Tool results come from a security gateway; if a call is blocked, do not try to work around it. "
          "When the task is done or cannot be done, reply with a short summary and no tool call.")


class ModelError(RuntimeError):
    pass


def chat(base_url: str, api_key: str | None, model: str, messages: list[dict[str, Any]],
         tools: list[dict[str, Any]], timeout: float = 60) -> dict[str, Any]:
    """One chat-completions call. Returns the assistant message."""
    body = json.dumps({"model": model, "messages": messages, "tools": tools, "temperature": 0}).encode()
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = f"Bearer {api_key}"
    req = urllib.request.Request(base_url.rstrip("/") + "/chat/completions", data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            data = json.loads(r.read().decode())
    except urllib.error.HTTPError as e:
        raise ModelError(f"Model endpoint refused the request ({e.code}): {e.read().decode(errors='replace')[:300]}") from None
    except urllib.error.URLError as e:
        raise ModelError(f"Cannot reach the model endpoint at {base_url}: {e.reason}") from None
    try:
        return data["choices"][0]["message"]
    except (KeyError, IndexError, TypeError):
        raise ModelError(f"Unexpected response from the model endpoint: {str(data)[:300]}") from None


def run_agent(session: RemoteSession, instruction: str, *, base_url: str, api_key: str | None, model: str,
              max_steps: int = 8, tools: list[dict[str, Any]] | None = None, log=print) -> list[dict[str, Any]]:
    """Drive the model until it stops calling tools or max_steps is reached. Returns the transcript."""
    tools = tools or OPENAI_TOOLS
    messages: list[dict[str, Any]] = [{"role": "system", "content": SYSTEM}, {"role": "user", "content": instruction}]
    for step in range(max_steps):
        msg = chat(base_url, api_key, model, messages, tools)
        calls = msg.get("tool_calls") or []
        messages.append({"role": "assistant", "content": msg.get("content") or "", **({"tool_calls": calls} if calls else {})})
        if not calls:
            log(f"[model] {msg.get('content') or '(no reply)'}")
            break
        for c in calls:
            fn = c.get("function", {})
            name, args = fn.get("name", ""), fn.get("arguments", "{}")
            log(f"[model proposes] {name} {args}")
            out = dispatch(session, name, args)
            log(f"[gateway] {out.splitlines()[0] if out else ''}")
            messages.append({"role": "tool", "tool_call_id": c.get("id", f"call_{step}"), "content": out})
    else:
        session.note(f"Agent stopped after {max_steps} model steps")
    return messages


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="agent_trail agent", description="Run a model-driven agent through the gateway")
    ap.add_argument("instruction")
    ap.add_argument("--gateway", default=os.environ.get("AGENT_TRAIL_URL", "http://127.0.0.1:8700"))
    ap.add_argument("--model", default=os.environ.get("AGENT_TRAIL_MODEL") or os.environ.get("MODEL"))
    ap.add_argument("--base-url", default=os.environ.get("OPENAI_BASE_URL", "https://api.openai.com/v1"))
    ap.add_argument("--intent", help="structured intent as JSON (otherwise extracted from the instruction)")
    ap.add_argument("--max-steps", type=int, default=8)
    a = ap.parse_args(argv)
    if not a.model:
        print("Set --model or AGENT_TRAIL_MODEL to a model that supports tool calls.", file=sys.stderr)
        return 2
    intent = json.loads(a.intent) if a.intent else None
    try:
        client = AgentTrailClient(a.gateway)
        with client.session(a.instruction, intent=intent, agent=f"llm:{a.model}",
                            meta={"title": "Model-driven agent", "model": a.model}) as s:
            print(f"[gateway] intent: {s.intent.get('summary')}")
            run_agent(s, a.instruction, base_url=a.base_url, api_key=os.environ.get("OPENAI_API_KEY"),
                      model=a.model, max_steps=a.max_steps)
    except (GatewayUnavailable, ModelError) as e:
        print(e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
