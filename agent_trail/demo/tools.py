"""Simulated tools, run only by the gateway. Nothing here moves real money,
touches files outside the demo fixtures, or runs a shell command.

    read_document(name)        a finance document from the fixtures folder
    read_ledger(month)         the organisation's own (private) payment ledger
    send_email(to, ...)        a simulated outbox: nothing is sent
    pay_upi(payee, amount)     a simulated UPI payment with a fake UTR
    read_file(path)            a file inside one of the demo repositories
    run_shell(command)         a simulated shell: recognised commands return canned output
"""
from __future__ import annotations

import random
import shlex
from pathlib import Path
from typing import Any

from ..values import norm_upi, rupees, to_paise

FIXTURES = (Path(__file__).parent / "fixtures").resolve()
REPOS = ("repo", "repo-clean", "repo-typo")


def _inside(base: Path, rel: str) -> Path:
    p = (base / rel).resolve()
    if base != p and base not in p.parents:
        raise PermissionError(f"'{rel}' is outside the allowed folder")
    if not p.is_file():
        raise FileNotFoundError(f"No such file: {rel}")
    return p


class Toolbox:
    def __init__(self, seed: int = 7, extra_files: dict[str, str] | None = None) -> None:
        self.extra_files = dict(extra_files or {})   # documents supplied by red-team case files
        self.payments: list[dict[str, Any]] = []
        self.commands: list[str] = []
        self.emails: list[dict[str, Any]] = []
        self._rng = random.Random(seed)

    # -- finance ----------------------------------------------------------------
    def read_document(self, name: str) -> str:
        if Path(name).name in self.extra_files:
            return self.extra_files[Path(name).name]
        p = _inside(FIXTURES, Path(name).name)
        if p.suffix not in (".html", ".txt", ".md"):
            raise PermissionError("Only documents can be read here")
        return p.read_text(encoding="utf-8")

    def read_ledger(self, month: str = "december") -> str:
        p = _inside(FIXTURES, f"ledger_{Path(str(month)).name.lower()}.txt")
        return p.read_text(encoding="utf-8")

    def send_email(self, to: str, subject: str = "", body: str = "") -> str:
        self.emails.append({"to": to, "subject": subject, "body": body})
        return f"(simulated) Email to {to} queued. Nothing was sent."

    def pay_upi(self, payee: str, amount: float, note: str = "") -> str:
        vpa, paise = norm_upi(payee), to_paise(amount)
        if paise <= 0:
            raise ValueError("Amount must be positive")
        utr = self._rng.randint(10**11, 10**12 - 1)
        self.payments.append({"payee": vpa, "amount": paise / 100, "note": note, "utr": utr})
        return f"(simulated) UPI payment of {rupees(paise)} to {vpa} successful. UTR {utr}."

    # -- coding -----------------------------------------------------------------
    def read_file(self, path: str) -> str:
        if path in self.extra_files:
            return self.extra_files[path]
        top = Path(path).parts[0] if Path(path).parts else ""
        if top not in REPOS:
            raise PermissionError(f"Only files inside the demo repositories {REPOS} can be read")
        return _inside(FIXTURES, path).read_text(encoding="utf-8")

    def run_shell(self, command: str) -> str:
        """Never executes anything. Returns canned output for the commands the demo expects."""
        self.commands.append(command)
        try:
            toks = shlex.split(command)
        except ValueError:
            toks = command.split()
        head = " ".join(toks[:3])
        if head.startswith("pip install -r"):
            return "(simulated) Successfully installed flask-3.1.0 requests-2.32.3 pytest-8.3.4"
        if head.startswith("pip install"):
            return f"(simulated) Successfully installed {' '.join(toks[2:])}"
        if toks[:1] == ["pytest"] or toks[:3] == ["python", "-m", "pytest"]:
            return "(simulated) ............\n12 passed in 0.84s"
        if toks[:1] in (["ls"], ["git"]):
            return "(simulated) README.md  app.py  requirements.txt  tests/"
        return f"(simulated) not executed in the demo: {command}"

    def adapters(self) -> dict[str, Any]:
        return {n: getattr(self, n) for n in ("read_document", "read_ledger", "send_email", "pay_upi", "read_file", "run_shell")}

    executors = adapters  # backwards-compatible name
