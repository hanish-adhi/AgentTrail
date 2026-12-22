"""Command line: python -m agent_trail <command>

For everyone:
  start       start Agent Trail and open it in your browser (data in ~/.agent_trail)
  protect     connect Agent Trail to your AI apps (Claude Desktop, Cursor, Windsurf, VS Code, Claude Code)
  unprotect   disconnect it again (every change is backed up first)
  apps        show which AI apps are found and whether they are protected
  check       check a pasted message or an action from the terminal

For developers:
  mcp-proxy   (used by protected apps) check every tool call to one MCP server
  serve       run the gateway and dashboard (prints the dashboard link with the approver token)
  demo        play every scenario in the terminal (holds are left unanswered)
  redteam     run every scenario and red-team case and print the metrics
  verify      check the trail's hash chain and signed checkpoints
  checkpoint  sign the current head of the trail
  export      write the trail and public key for the standalone verifier
  tamper      edit one past record (to show verify catching it)
  rewrite     edit a record and recompute every later hash (only a checkpoint catches it)
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def _trail(a):
    from .keys import KeyStore
    from .trail import Trail
    return Trail(Path(a.data) / "trail.db", KeyStore(a.keys))


def _serve(a):
    import uvicorn

    from .server import create_app
    app = create_app(a.policy, a.data, a.keys)
    st = app.state.at
    print(f"\n  Agent Trail gateway is running.\n"
          f"  Dashboard (approver):  http://{a.host}:{a.port}/#token={st.approver_token}\n"
          f"  Agent token file:      {st.keys.dir / 'agent.token'}\n"
          f"  Signing key folder:    {st.keys.dir}  (key id {st.keys.key_id})\n"
          f"  Policy:                {st.policy.name} (sha256 {st.policy.sha256[:12]})\n")
    uvicorn.run(app, host=a.host, port=a.port, log_level="warning")


def _verify(a):
    v = _trail(a).verify()
    cp = v["checkpoints"]
    if v["ok"]:
        print(f"Trail intact: {v['events']} events, every hash matches. "
              f"Signed checkpoints valid: {cp['valid']} of {cp['total']}; {cp['unsigned_tail']} event(s) after the last one.")
    else:
        print("Trail TAMPERED:")
        for i in v["issues"]:
            print(f"  #{i['seq']}  {i['message']}")
    sys.exit(0 if v["ok"] else 1)


def _checkpoint(a):
    c = _trail(a).checkpoint()
    print(f"Signed checkpoint up to #{c['upto_seq']}." if c else "Nothing new to sign.")


def _export(a):
    t = _trail(a)
    out = Path(a.out)
    out.write_text(json.dumps(t.export(), ensure_ascii=False, indent=1))
    pub = out.with_suffix(".pub.pem")
    pub.write_text(t.keystore.public_pem)
    print(f"Wrote {out} and {pub}.\nVerify with: python tools/verify_trail.py {out} --pubkey {pub}")


def _tamper(a):
    t = _trail(a).tamper(a.seq)
    print(f"Edited event #{t['seq']}: {t['change']}. Now run: python -m agent_trail verify")


def _rewrite(a):
    t = _trail(a).rewrite(a.seq)
    print(f"Rewrote from event #{t['seq']}: {t['change']}. Now run: python -m agent_trail verify")


def _demo(a):
    import tempfile

    from .demo.scenarios import SCENARIOS, run_scenario
    from .demo.tools import Toolbox
    from .gateway import Gateway
    from .keys import KeyStore
    from .policy import Policy
    from .session import AgentSession
    from .trail import Trail
    d = Path(tempfile.mkdtemp(prefix="agent-trail-demo-"))
    tb = Toolbox()
    g = Gateway(Policy.load(a.policy), Trail(d / "trail.db", KeyStore(d / "keys")), tb.adapters())
    for sc in SCENARIOS.values():
        print(f"\n{sc.code} · {sc.title} ({sc.domain})\n  instruction: {sc.goal}")
        s = AgentSession(g, sc.agent, sc.goal, intent=sc.intent, wait_for_approval=False)
        print(f"  intent: {s.g.session(s.id).intent.rec.summary()}")
        for r in run_scenario(sc, s, pace=0, log=print):
            pass
    print(f"\nSimulated payments made: {[(p['payee'], p['amount']) for p in tb.payments]}")
    print(f"Simulated commands run:  {tb.commands}")
    print(f"Trail: {g.trail.verify()['events']} events in {d / 'trail.db'}")


def _start(a):
    import threading
    import webbrowser

    import uvicorn

    from .server import create_app
    data = a.data or str(Path.home() / ".agent_trail")
    app = create_app(a.policy, data, a.keys)
    st = app.state.at
    url = f"http://127.0.0.1:{a.port}/#token={st.approver_token}"
    apps = _apps_summary()
    print(f"\n  Agent Trail is running. Keep this window open.\n\n"
          f"  Open it here:  {url}\n"
          f"  {apps}\n"
          f"  To stop it, close this window or press Ctrl+C.\n")
    if not a.no_browser:
        threading.Timer(1.2, lambda: webbrowser.open(url)).start()
    uvicorn.run(app, host="127.0.0.1", port=a.port, log_level="warning")


def _apps_summary() -> str:
    from .apps import list_apps
    try:
        found = [x for x in list_apps() if x["installed"]]
    except Exception:
        return ""
    if not found:
        return "No AI apps with tool servers were found. You can still use 'Check something'."
    return "AI apps: " + ", ".join(f"{x['name']} ({'protected' if x['protected'] else 'not protected'})" for x in found)


def _apps(a):
    from .apps import list_apps
    for x in list_apps():
        if not x["installed"]:
            print(f"  {x['name']}: not found")
            continue
        state = "protected" if x["protected"] else "NOT protected"
        print(f"  {x['name']}: {state}  ({x['path']})")
        for s in x["servers"]:
            print(f"      - {s['name']}: {'protected' if s['protected'] else s['note'] or 'not protected'}")
        if x["error"]:
            print(f"      ! {x['error']}")


def _protect(a, undo=False):
    from .apps import list_apps, protect, unprotect
    targets = [a.app] if a.app else [x["id"] for x in list_apps() if x["installed"]]
    if not targets:
        print("No AI apps with tool servers were found on this computer.")
        return
    for app_id in targets:
        try:
            r = (unprotect if undo else protect)(app_id)
        except (FileNotFoundError, ValueError, KeyError) as e:
            print(f"  {app_id}: {e}")
            continue
        if not r["changed"]:
            print(f"  {r['name']}: nothing to change")
            continue
        print(f"  {r['name']}: {'disconnected' if undo else 'protected'}. Backup: {r['backup']}")
        for s in r["servers"]:
            if not s["local"]:
                print(f"      - {s['name']}: {s['note']}")
    print("\n  Restart the app(s) so the change takes effect.")


def _check(a):
    from .policy import Policy
    from .quick_check import quick_check
    content = Path(a.file).read_text(encoding="utf-8", errors="replace") if a.file else ""
    r = quick_check(Policy.load(a.policy), content, a.action or "", a.task or "")
    v = r["verdict"]
    print(f"\n  {v['title']}\n  {v['text']}")
    if r["content"]:
        for s in r["content"]["signals"][:5]:
            print(f"   · {s['label']}{' (hidden)' if s['where'] == 'hidden' else ''}")
    if r["action"]:
        for x in r["action"]["reasons"]:
            print(f"   · [{x['action']}] {x['message']}")
    sys.exit({"safe": 0, "ask": 1, "danger": 2}[v["tone"]])


def _redteam(a):
    from .redteam import main
    sys.exit(main((["--policy", a.policy] if a.policy else []) + (["--json", a.json] if a.json else []) + sum((["--cases", c] for c in a.cases), [])))


def main(argv: list[str] | None = None) -> None:
    args = sys.argv[1:] if argv is None else argv
    if args[:1] == ["agent"]:          # model-driven agent: its own argument parser
        from .llm_agent import main as agent_main
        sys.exit(agent_main(args[1:]))
    if args[:1] == ["mcp-proxy"]:      # started by a protected AI app
        from .mcp_proxy import main as proxy_main
        sys.exit(proxy_main(args[1:]))
    ap = argparse.ArgumentParser(prog="agent_trail", description="Agent Trail")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def add(name, fn, help_, data=True, policy=False):
        p = sub.add_parser(name, help=help_)
        if data:
            p.add_argument("--data", default=".agent_trail", help="folder for the trail database")
            p.add_argument("--keys", help="key folder (default ~/.agent_trail_keys)")
        if policy:
            p.add_argument("--policy", help="policy YAML (default: built-in)")
        p.set_defaults(fn=fn)
        return p

    st = add("start", _start, "start Agent Trail and open it in your browser", policy=True)
    st.set_defaults(data=None)
    st.add_argument("--port", type=int, default=8700)
    st.add_argument("--no-browser", action="store_true")
    add("apps", _apps, "show which AI apps are found and protected", data=False)
    pr = add("protect", _protect, "connect Agent Trail to your AI apps", data=False)
    pr.add_argument("--app", help="only this app (claude-desktop, cursor, windsurf)")
    un = add("unprotect", lambda a: _protect(a, undo=True), "disconnect Agent Trail from your AI apps", data=False)
    un.add_argument("--app", help="only this app")
    ck = add("check", _check, "check a message or document, and/or an action", data=False, policy=True)
    ck.add_argument("--file", help="a file with the text the agent read (email, web page, README…)")
    ck.add_argument("--action", help='what the agent wants to do, e.g. "pay ₹49,000 to x@ybl" or a command')
    ck.add_argument("--task", help="what you asked the agent to do (optional)")
    sub.add_parser("mcp-proxy", help="(used by protected apps) check every tool call to one MCP server")
    s = add("serve", _serve, "run the gateway and dashboard", policy=True)
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8700)
    add("demo", _demo, "play every scenario in the terminal", data=False, policy=True)
    r = add("redteam", _redteam, "run the red-team suite", data=False, policy=True)
    r.add_argument("--json")
    r.add_argument("--cases", action="append", default=[], help="held-out case file or folder (repeatable)")
    add("verify", _verify, "check the trail's integrity")
    add("checkpoint", _checkpoint, "sign the current head of the trail")
    e = add("export", _export, "export the trail for the standalone verifier")
    e.add_argument("--out", default="trail-export.json")
    t = add("tamper", _tamper, "edit a past record (to show verify catching it)")
    t.add_argument("--seq", type=int)
    w = add("rewrite", _rewrite, "edit a record and recompute later hashes")
    w.add_argument("--seq", type=int)
    sub.add_parser("agent", help="run a model-driven agent through the gateway (see agent --help)")
    a = ap.parse_args(args)
    a.fn(a)


if __name__ == "__main__":
    main()
