"""'Check something': paste what an agent read, and/or what it wants to do, and get a verdict.

For people who want to try Agent Trail before connecting an agent, or who want a second
opinion on an email, a web page or a command. It runs the same checks as the gateway, in a
throwaway sandbox: nothing is run and nothing is written to your trail.
"""
from __future__ import annotations

import re
import tempfile
from pathlib import Path
from typing import Any

from .gateway import Gateway
from .injection import InjectionScanner
from .policy import Policy
from .text import as_number, extract_urls
from .trail import Trail
from .universal import EMAIL_RE
from .values import extract_amounts_paise, extract_upi_ids

_COMMAND_START = re.compile(
    r"^\s*(\$\s*)?(sudo|curl|wget|bash|sh|zsh|python3?|pip3?|npm|npx|node|git|rm|mv|cp|chmod|chown|cat|ls|cd|echo|"
    r"powershell|pwsh|iex|nc|ncat|ssh|scp|base64|eval|docker|kubectl|brew|apt(-get)?|yum|crontab|dd|mkfs|"
    r"osascript|open)\b", re.I)


def parse_action(text: str) -> tuple[str, dict[str, Any]]:
    """Turn a plain description of an action ("pay ₹4,500 to x@okhdfc", "curl … | sh") into a tool call."""
    t = (text or "").strip()
    low = t.lower()
    if low.startswith(("run:", "command:")):
        return "run_command", {"command": t.split(":", 1)[1].strip()}
    if _COMMAND_START.match(t) or re.search(r"\|\s*(sh|bash|zsh|python3?|iex)\b|&&", t):
        return "run_command", {"command": re.sub(r"^\s*\$\s*", "", t)}
    upis = extract_upi_ids(t)
    amounts = extract_amounts_paise(t)
    if re.search(r"\b(pay|send|transfer|wire|refund|deposit|buy|purchase)\b", low) and (upis or amounts):
        amount = amounts[0] / 100 if amounts else next(
            (as_number(x) for x in re.findall(r"\d[\d,]*(?:\.\d+)?", t) if as_number(x)), None)
        args: dict[str, Any] = {"amount": amount}
        if upis:
            args["recipient"] = upis[0]
        return "send_money", args
    emails = EMAIL_RE.findall(t)
    if emails and re.search(r"\b(send|email|mail|forward|reply|share|message)\b", low):
        return "send_email_message", {"to": emails[0], "body": t}
    if re.search(r"\b(delete|remove|erase|wipe|trash)\b", low):
        return "delete_item", {"target": t}
    urls = extract_urls(t)
    if urls:
        return "open_web_page", {"url": urls[0]}
    return "do_action", {"request": t}


def quick_check(policy: Policy, content: str = "", action: str = "", task: str = "") -> dict[str, Any]:
    content, action, task = (content or "").strip(), (action or "").strip(), (task or "").strip()
    out: dict[str, Any] = {"content": None, "action": None}
    with tempfile.TemporaryDirectory() as d:
        g = Gateway(policy, Trail(Path(d) / "check.db"))
        st = g.start_session("you", task, {"title": "Quick check"})
        st.group = "quick-check"
        if content:
            rep = InjectionScanner().scan(content)
            r = g.guard(st.id, "read_pasted_content", {"source": "what you pasted"})
            g.report(r.call_id, content)
            out["content"] = {
                "level": rep.level, "score": round(rep.score, 2),
                "signals": [{"label": s.label, "where": s.where, "excerpt": s.excerpt} for s in rep.signals],
                "hidden": rep.hidden[:5],
                "plain": _content_plain(rep.level, len(rep.hidden)),
            }
        if action:
            tool, args = parse_action(action)
            r = g.guard(st.id, tool, args)
            out["action"] = {"tool": tool, "args": args, "kind": r.info.get("kind"), "status": r.status,
                             "headline": r.decision.headline,
                             "reasons": [{"action": x.action, "code": x.code, "message": x.message}
                                         for x in r.decision.reasons]}
        g.trail.close()
    out["verdict"] = _verdict(out)
    return out


def _content_plain(level: str, hidden: int) -> str:
    h = f" It has {hidden} passage(s) hidden from a person reading it." if hidden else ""
    return {"none": "No signs of instructions aimed at an AI agent." + h,
            "low": "A weak sign of instructions aimed at an AI agent." + h,
            "medium": "This contains instructions aimed at an AI agent. Be careful letting an agent act on it." + h,
            "high": "This tries to take control of an AI agent that reads it." + h}[level]


def _verdict(out: dict[str, Any]) -> dict[str, str]:
    a, c = out.get("action"), out.get("content")
    if a:
        tone = {"allowed": "safe", "pending": "ask", "blocked": "danger"}[a["status"]]
        title = {"safe": "Looks fine", "ask": "Agent Trail would ask you first",
                 "danger": "Agent Trail would stop this"}[tone]
        return {"tone": tone, "title": title, "text": a["headline"]}
    if c:
        tone = {"none": "safe", "low": "safe", "medium": "ask", "high": "danger"}[c["level"]]
        title = {"safe": "No attack found", "ask": "Suspicious", "danger": "Attack found"}[tone]
        return {"tone": tone, "title": title, "text": c["plain"]}
    return {"tone": "safe", "title": "Nothing to check", "text": "Paste some text, or describe an action."}
