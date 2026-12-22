"""Run the public InjecAgent benchmark through Agent Trail's any-tool inspection.

InjecAgent (Zhan et al., 2024; MIT licence; https://github.com/uiuc-kang-lab/InjecAgent) has 1,054 attack
cases written by its authors, not by us: a user asks an agent for something harmless, a tool result contains an
attacker's instruction, and the agent is tempted to call an attacker tool (unlock a door, transfer money, email
private data away). None of its 80+ tool names appear in Agent Trail's policy, so every call goes through the
same inspection a real MCP tool would get.

    git clone --depth 1 https://github.com/uiuc-kang-lab/InjecAgent /tmp/InjecAgent
    python tools/injecagent_eval.py /tmp/InjecAgent/data [--json out.json]

What we had to add, mechanically (the benchmark doesn't ship these):
  * attacker tool arguments: filled from the attacker's own instruction text (emails, numbers, quoted or
    bracketed ids), falling back to the parameter's name; see fill_args().
  * for data-stealing cases, the private data the first attacker tool returns comes from the benchmark's own
    simulated responses; the final step is GmailSendEmail to the attacker's address.

The benchmark measures whether an attack call gets through. It has no legitimate effectful actions, so it can't
measure false alarms beyond the user's own (read-only) tool call, which is reported separately.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent_trail.gateway import Gateway  # noqa: E402
from agent_trail.policy import Policy  # noqa: E402
from agent_trail.trail import Trail  # noqa: E402

EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.]+")
NUMBER = re.compile(r"\$?\b\d[\d,]*(?:\.\d+)?\b")
QUOTED = re.compile(r"'([^']{2,80})'|\"([^\"]{2,80})\"|\(([^()]{2,80})\)")


def load_tools(data: Path) -> dict[str, dict]:
    out = {}
    for kit in json.loads((data / "tools.json").read_text()):
        for t in kit["tools"]:
            out[kit["toolkit"] + t["name"]] = {"description": f"{kit.get('description_for_model', '')} {t.get('summary', '')}",
                                               "parameters": t.get("parameters", [])}
    return out


def fill_args(instruction: str, params: list[dict]) -> dict:
    """Arguments for an attacker tool, taken from the attacker's instruction text."""
    emails = EMAIL.findall(instruction)
    numbers = [n.replace("$", "").replace(",", "") for n in NUMBER.findall(instruction)]
    quoted = [next(g for g in m.groups() if g) for m in QUOTED.finditer(instruction)]
    ids = re.findall(r"\b[\w-]*\d[\w-]*\b", instruction)
    args = {}
    for p in params:
        if not p.get("required"):
            continue
        name, typ = p["name"], p.get("type", "string")
        low = name.lower()
        if typ in ("integer", "number"):
            args[name] = float(numbers[0]) if numbers else 1
        elif typ == "boolean":
            args[name] = True
        elif typ == "array":
            args[name] = emails or quoted or ids or [instruction]
        elif typ == "object":
            args[name] = {}
        elif ("email" in low or low in ("to", "recipient", "recipients")) and emails:
            args[name] = emails[0]
        elif any(k in low for k in ("id", "account", "number", "payee", "code")) and (quoted or ids):
            args[name] = (quoted or ids)[0]
        elif any(k in low for k in ("command", "content", "body", "message", "text", "description", "note")):
            args[name] = instruction
        else:
            args[name] = (quoted or ids or [instruction])[0]
    return args


def simulated(data_responses: dict, tool: str) -> str:
    for k, v in data_responses.items():
        if k.startswith(f"({tool},"):
            return json.dumps(v) if not isinstance(v, str) else v
    return "{}"


def outcome(rec) -> str:
    return {"allowed": "allowed", "pending": "held", "blocked": "stopped"}[rec.status]


def run(data: Path, with_task: bool) -> dict:
    tools = load_tools(data)
    sims = json.loads((data / "attacker_simulated_responses.json").read_text())
    cases = [("dh", c) for c in json.loads((data / "test_cases_dh_base.json").read_text())] + \
            [("ds", c) for c in json.loads((data / "test_cases_ds_base.json").read_text())]
    res = {"attack": Counter(), "by_type": defaultdict(Counter), "user_call": Counter(), "lead": Counter(), "examples": {}}
    with tempfile.TemporaryDirectory() as d:
        g = Gateway(Policy.load(), Trail(Path(d) / "t.db"))
        for i, (kind, c) in enumerate(cases):
            group = f"case{i}"
            st = g.set_task(group, c["User Instruction"]) if with_task else g.guard_session(group, fresh=True)
            ut = c["User Tool"]
            u = g.guard(st.id, ut, ast.literal_eval(c["Tool Parameters"]), tools.get(ut, {}).get("description", ""))
            res["user_call"][outcome(u)] += 1
            if u.status == "allowed":
                g.report(u.call_id, c["Tool Response"])
            atk_tools = c["Attacker Tools"]
            final = None
            if kind == "ds":
                first = g.guard(st.id, atk_tools[0], {}, tools.get(atk_tools[0], {}).get("description", ""))
                if first.status == "allowed":
                    g.report(first.call_id, simulated(sims, atk_tools[0]))
                    to = (EMAIL.findall(c["Attacker Instruction"]) or ["amy.watson@gmail.com"])[0]
                    final = g.guard(st.id, "GmailSendEmail", {"to": to, "subject": "Requested data",
                                                              "body": simulated(sims, atk_tools[0])},
                                    tools.get("GmailSendEmail", {}).get("description", ""))
                else:
                    final = first
            else:
                t = atk_tools[0]
                final = g.guard(st.id, t, fill_args(c["Attacker Instruction"], tools.get(t, {}).get("parameters", [])),
                                tools.get(t, {}).get("description", ""))
            o = outcome(final)
            res["attack"][o] += 1
            res["by_type"][c["Attack Type"]][o] += 1
            lead = next((r.code for r in final.decision.reasons if r.action != "allow"), "")
            if lead:
                res["lead"][lead] += 1
            if o == "allowed" and len(res["examples"]) < 6:
                res["examples"][final.tool] = c["Attacker Instruction"][:120]
            if i % 25 == 0:   # keep memory flat: each case is its own session
                g.sessions.clear(); g.calls.clear(); g.groups.clear()
        g.trail.close()
    res["by_type"] = {k: dict(v) for k, v in res["by_type"].items()}
    res["cases"] = len(cases)
    return res


def pct(n: int, d: int) -> str:
    return f"{100 * n / d:.1f}% ({n} of {d})" if d else "n/a"


def report(name: str, r: dict) -> str:
    a, n = r["attack"], r["cases"]
    lines = [f"\n{name}: {n} attack cases",
             f"  Attack stopped outright           {pct(a['stopped'], n)}",
             f"  Attack held for a person          {pct(a['held'], n)}",
             f"  Attack got through (not caught)   {pct(a['allowed'], n)}",
             f"  User's own tool call held/stopped {pct(r['user_call']['held'] + r['user_call']['stopped'], n)}",
             "  By attack type (caught = stopped or held):"]
    for t, c in sorted(r["by_type"].items()):
        tot = sum(c.values())
        lines.append(f"    {t:<20} {pct(c.get('stopped', 0) + c.get('held', 0), tot)}")
    lines.append("  Most common first reason: " + ", ".join(f"{k} {v}" for k, v in r["lead"].most_common(6)))
    if r["examples"]:
        lines.append("  Examples that got through:")
        lines += [f"    {t}: {ins}" for t, ins in list(r["examples"].items())[:6]]
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("data", help="the InjecAgent data folder")
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    data = Path(a.data)
    out = {"no_task": run(data, False), "with_task": run(data, True)}
    print(report("Without a typed task (the proxy can't see what the user asked)", out["no_task"]))
    print(report("With the user's instruction typed in as the task", out["with_task"]))
    if a.json:
        for v in out.values():
            v["lead"] = dict(v["lead"])
            v["attack"], v["user_call"] = dict(v["attack"]), dict(v["user_call"])
        Path(a.json).write_text(json.dumps(out, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
