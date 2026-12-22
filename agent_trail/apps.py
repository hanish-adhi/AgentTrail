"""Connect Agent Trail to the AI apps on this computer, and disconnect it again.

Desktop AI apps (Claude Desktop, Cursor, Windsurf…) get their tools from MCP servers listed
in a JSON settings file. Protecting an app rewrites each local server entry so the app starts
Agent Trail's proxy, which starts the real server and checks every tool call in between:

    before:  "gmail": {"command": "npx", "args": ["-y", "gmail-mcp"]}
    after:   "gmail": {"command": "/…/python", "args": ["-m", "agent_trail", "mcp-proxy",
                       "--app", "claude-desktop", "--name", "gmail", "--", "npx", "-y", "gmail-mcp"],
                       "env": {"AGENT_TRAIL_WRAPPED": "1", "PYTHONPATH": "/…"}}

A timestamped backup of the file is written before every change, and unprotect() restores
each entry exactly. Servers reached over the internet (a "url" instead of a "command") cannot
be wrapped this way yet and are reported as not protected.
"""
from __future__ import annotations

import json
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

PKG_ROOT = str(Path(__file__).resolve().parent.parent)
MARK = "AGENT_TRAIL_WRAPPED"


def _home() -> Path:
    return Path(os.environ.get("AGENT_TRAIL_APPS_HOME") or Path.home())


def known_apps() -> list[dict[str, Any]]:
    h = _home()
    if sys.platform == "darwin":
        support = h / "Library/Application Support"
    elif sys.platform.startswith("win"):
        support = Path(os.environ.get("APPDATA") or h / "AppData/Roaming")
    else:
        support = h / ".config"
    return [
        {"id": "claude-desktop", "name": "Claude Desktop", "path": support / "Claude/claude_desktop_config.json",
         "key": "mcpServers", "tip": "Quit and reopen Claude Desktop after connecting."},
        {"id": "cursor", "name": "Cursor", "path": h / ".cursor/mcp.json", "key": "mcpServers",
         "tip": "Restart Cursor after connecting."},
        {"id": "windsurf", "name": "Windsurf", "path": h / ".codeium/windsurf/mcp_config.json", "key": "mcpServers",
         "tip": "Restart Windsurf after connecting."},
        {"id": "vscode", "name": "VS Code", "path": support / "Code/User/mcp.json", "key": "servers",
         "tip": "Covers servers in your user mcp.json, not a project's .vscode/mcp.json. Restart VS Code after connecting."},
        {"id": "claude-code", "name": "Claude Code", "path": h / ".claude.json", "key": "mcpServers",
         "tip": "Close Claude Code first. Covers servers added with --scope user, not per-project ones."},
    ]


def _load(path: Path) -> dict[str, Any]:
    text = path.read_text(encoding="utf-8")
    data = json.loads(text) if text.strip() else {}
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a settings file Agent Trail understands")
    return data


def _save(path: Path, data: dict[str, Any]) -> Path:
    backup = path.with_name(f"{path.name}.agent-trail-backup-{time.strftime('%Y%m%d-%H%M%S')}")
    if path.exists():
        shutil.copy2(path, backup)
    tmp = path.with_name(path.name + ".agent-trail-tmp")
    tmp.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return backup


def is_wrapped(entry: dict[str, Any]) -> bool:
    return (entry.get("env") or {}).get(MARK) == "1" or "mcp-proxy" in (entry.get("args") or [])[:4]


def wrap(app_id: str, name: str, entry: dict[str, Any]) -> dict[str, Any]:
    if is_wrapped(entry) or "command" not in entry or entry.get("type", "stdio") != "stdio":
        return entry
    env = dict(entry.get("env") or {})
    marks = {MARK: "1", "AGENT_TRAIL_HAD_ENV": "1" if "env" in entry else "0"}
    if "PYTHONPATH" in env:
        marks["AGENT_TRAIL_ORIG_PYTHONPATH"] = env["PYTHONPATH"]
        env["PYTHONPATH"] = PKG_ROOT + os.pathsep + env["PYTHONPATH"]
    else:
        env["PYTHONPATH"] = PKG_ROOT
    new = {k: v for k, v in entry.items() if k not in ("command", "args", "env")}
    new["command"] = sys.executable
    new["args"] = ["-m", "agent_trail", "mcp-proxy", "--app", app_id, "--name", name, "--",
                   str(entry["command"]), *[str(a) for a in entry.get("args") or []]]
    new["env"] = {**env, **marks}
    return new


def unwrap(entry: dict[str, Any]) -> dict[str, Any]:
    if not is_wrapped(entry):
        return entry
    args = list(entry.get("args") or [])
    if "--" not in args:
        raise ValueError("This entry was changed by hand; restore it from the backup file")
    i = args.index("--")
    original = args[i + 1:]
    env = dict(entry.get("env") or {})
    had_env = env.pop("AGENT_TRAIL_HAD_ENV", "1") == "1"
    env.pop(MARK, None)
    if "AGENT_TRAIL_ORIG_PYTHONPATH" in env:
        env["PYTHONPATH"] = env.pop("AGENT_TRAIL_ORIG_PYTHONPATH")
    else:
        env.pop("PYTHONPATH", None)
    out = {k: v for k, v in entry.items() if k not in ("command", "args", "env")}
    out["command"], out["args"] = original[0], original[1:]
    if had_env or env:
        out["env"] = env
    return out


def status(app: dict[str, Any]) -> dict[str, Any]:
    path: Path = app["path"]
    res = {"id": app["id"], "name": app["name"], "path": str(path), "installed": path.exists(), "tip": app.get("tip", ""),
           "servers": [], "protected": False, "error": None}
    if not path.exists():
        return res
    try:
        servers = (_load(path).get(app["key"]) or {})
    except (ValueError, json.JSONDecodeError) as e:
        res["error"] = f"Could not read the settings file: {e}"
        return res
    for name, entry in servers.items():
        if not isinstance(entry, dict):
            continue
        local = "command" in entry and entry.get("type", "stdio") == "stdio"
        res["servers"].append({"name": name, "local": local, "protected": local and is_wrapped(entry),
                               "note": "" if local else "Reached over the internet: not protected yet"})
    local = [s for s in res["servers"] if s["local"]]
    res["protected"] = bool(local) and all(s["protected"] for s in local)
    return res


def list_apps() -> list[dict[str, Any]]:
    return [status(a) for a in known_apps()]


def _find(app_id: str) -> dict[str, Any]:
    for a in known_apps():
        if a["id"] == app_id:
            return a
    raise KeyError(app_id)


def protect(app_id: str) -> dict[str, Any]:
    app = _find(app_id)
    path: Path = app["path"]
    if not path.exists():
        raise FileNotFoundError(f"{app['name']} does not seem to be installed (no {path})")
    data = _load(path)
    servers = data.get(app["key"]) or {}
    changed = {n: wrap(app_id, n, e) for n, e in servers.items() if isinstance(e, dict)}
    if changed == {n: e for n, e in servers.items() if isinstance(e, dict)}:
        return {**status(app), "changed": False, "backup": None}
    data[app["key"]] = {**servers, **changed}
    backup = _save(path, data)
    return {**status(app), "changed": True, "backup": str(backup)}


def unprotect(app_id: str) -> dict[str, Any]:
    app = _find(app_id)
    path: Path = app["path"]
    if not path.exists():
        raise FileNotFoundError(f"No settings file at {path}")
    data = _load(path)
    servers = data.get(app["key"]) or {}
    restored = {n: unwrap(e) for n, e in servers.items() if isinstance(e, dict)}
    if restored == {n: e for n, e in servers.items() if isinstance(e, dict)}:
        return {**status(app), "changed": False, "backup": None}
    data[app["key"]] = {**servers, **restored}
    backup = _save(path, data)
    return {**status(app), "changed": True, "backup": str(backup)}
