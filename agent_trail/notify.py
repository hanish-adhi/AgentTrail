"""Desktop notifications when an action is waiting for you (macOS, Linux, and Windows: untested there).

Off when AGENT_TRAIL_NOTIFY=0. A notification never blocks or changes a decision.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import sys
import threading


def _send(title: str, text: str) -> None:
    if sys.platform == "darwin" and shutil.which("osascript"):
        safe = lambda s: s.replace("\\", "\\\\").replace('"', '\\"')[:200]   # noqa: E731
        subprocess.run(["osascript", "-e", f'display notification "{safe(text)}" with title "{safe(title)}" '
                                           'sound name "Glass"'], timeout=5, capture_output=True)
    elif sys.platform.startswith("linux") and shutil.which("notify-send"):
        subprocess.run(["notify-send", "-u", "critical", title, text[:200]], timeout=5, capture_output=True)
    elif sys.platform.startswith("win") and shutil.which("powershell"):
        # Windows 10/11 toast through the built-in WinRT API. Not tested on Windows yet.
        esc = lambda s: s.replace("&", "&amp;").replace("<", "&lt;").replace("'", "''")[:200]   # noqa: E731
        script = (
            "[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null;"
            "[Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null;"
            "$x = New-Object Windows.Data.Xml.Dom.XmlDocument;"
            f"$x.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text>{esc(title)}</text><text>{esc(text)}</text></binding></visual></toast>');"
            "$t = New-Object Windows.UI.Notifications.ToastNotification $x;"
            "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Agent Trail').Show($t)")
        subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", script], timeout=10, capture_output=True)


def notify_hold(rec) -> None:
    if os.environ.get("AGENT_TRAIL_NOTIFY", "1") == "0":
        return
    text = rec.decision.headline.replace("Needs your OK: ", "") or f"{rec.tool} is waiting"
    threading.Thread(target=_send, args=("Agent Trail: needs your OK", text), daemon=True).start()
