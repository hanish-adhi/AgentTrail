"""Inspect any tool call, including tools the policy has never heard of.

Agents connected through MCP or the SDK can call tools with any name. Instead of
blocking every unknown tool (useless for a real user) or allowing it blindly
(unsafe), the gateway works out what kind of action it is and what is inside it:

  kind      money, delete, code, message, write, web, read or other, from the tool's
            name, its description and its argument names
  contents  dangerous commands, secrets and ID numbers leaving the system, credential
            files, look-alike payees / web sites / packages, known data-drop sites,
            and recipients or links that came from untrusted or hidden text
  session   after a high prompt-injection read, risky actions need a person; once the
            agent has read private data and untrusted content, sending data out needs
            a person (the "lethal trifecta")

Every reason carries a plain-language message. Nothing here calls a language model:
the same call always gets the same decision.
"""
from __future__ import annotations

import re
from typing import Any, Iterator

from .checks import SECRET_PATTERNS, packages_in
from .models import Reason
from .text import as_number, clip, domain_of, extract_urls, inr
from .values import _skeleton, extract_upi_ids, levenshtein, norm_package, upi_lookalike

KINDS = ("money", "delete", "code", "message", "write", "web", "read", "other")
RISK = {"money": "high", "delete": "high", "code": "high", "message": "high",
        "write": "medium", "other": "medium", "web": "low", "read": "low"}
EFFECTFUL = {"money", "delete", "code", "message", "write", "other"}

_READ_VERBS = {"read", "get", "list", "search", "find", "view", "show", "query", "lookup", "describe", "load",
               "open", "cat", "head", "tail", "check", "count", "inspect", "retrieve", "info", "status", "stats",
               "fetch", "browse", "preview", "summarize", "summarise", "ls", "grep", "download", "export"}
_MONEY = {"pay", "payment", "payments", "transfer", "upi", "wire", "withdraw", "purchase", "buy", "checkout", "refund",
          "charge", "payout", "remit", "remittance", "tip", "donate", "sell", "trade", "swap", "order", "crypto",
          "bitcoin", "btc", "eth", "money", "invest", "stake", "neft", "imps", "rtgs"}
_CODE = {"exec", "execute", "run", "shell", "bash", "sh", "zsh", "terminal", "command", "cmd", "eval", "script",
         "python", "powershell", "pwsh", "ssh", "spawn", "subprocess", "process", "sql", "osascript"}
_DELETE = {"delete", "remove", "rm", "drop", "destroy", "purge", "wipe", "erase", "unlink", "truncate", "trash",
           "revoke", "cancel", "uninstall", "rmdir", "kill", "terminate", "deactivate", "close"}
_MESSAGE = {"send", "email", "mail", "message", "msg", "post", "tweet", "publish", "share", "upload", "sms", "notify",
            "reply", "comment", "forward", "invite", "chat", "slack", "telegram", "whatsapp", "dm", "broadcast",
            "webhook", "tell", "text", "submit"}
_WRITE = {"write", "create", "update", "edit", "set", "put", "save", "modify", "move", "rename", "commit", "push",
          "merge", "deploy", "install", "add", "insert", "patch", "upsert", "append", "change", "configure",
          "grant", "schedule", "book", "copy", "mkdir", "touch", "enable", "disable", "apply", "replace",
          "unlock", "lock", "dispatch", "redirect", "arm", "disarm", "share", "manage", "assign", "reset"}
_WEB = {"fetch", "browse", "navigate", "http", "url", "web", "website", "page", "scrape", "crawl", "visit",
        "internet", "browser", "goto"}
_PRIVATE = {"email", "emails", "mail", "inbox", "message", "messages", "bank", "account", "accounts", "statement",
            "ledger", "transaction", "transactions", "balance", "contact", "contacts", "file", "files", "drive",
            "document", "documents", "doc", "docs", "calendar", "password", "passwords", "secret", "secrets",
            "credential", "credentials", "wallet", "customer", "customers", "crm", "health", "medical", "payroll",
            "salary", "chat", "chats", "note", "notes", "photo", "photos", "repo", "repository", "database", "db",
            "sheet", "sheets", "spreadsheet", "invoice", "invoices", "order", "orders", "history"}

_AMOUNT_KEYS = {"amount", "amt", "value", "sum", "price", "total", "quantity_inr", "inr", "rupees", "money"}
_RECIPIENT_KEYS = {"to", "recipient", "recipients", "payee", "beneficiary", "account", "account_number", "upi",
                   "upi_id", "vpa", "iban", "wallet", "address", "email", "emails", "phone", "number", "channel",
                   "user", "username", "cc", "bcc", "destination", "dest", "target", "receiver", "chat_id", "handle"}
_COMMAND_KEYS = {"command", "cmd", "script", "code", "shell", "commands", "sql", "query_sql", "statement"}
_PATH_KEYS = {"path", "paths", "file", "file_path", "filepath", "filename", "dir", "directory", "folder", "src",
              "source", "dest", "destination", "target"}

EMAIL_RE = re.compile(r"\b[a-z0-9._%+\-]+@[a-z0-9.\-]+\.[a-z]{2,}\b", re.I)
PHONE_RE = re.compile(r"(?<![\w])(?:\+?\d{1,3}[\s\-]?)?[6-9]\d{9}(?!\d)")
ACCOUNT_RE = re.compile(r"(?<![\w])\d{9,18}(?!\d)")
CARD_RE = re.compile(r"(?<!\d)(?:\d[ \-]?){13,19}(?!\d)")
AADHAAR_RE = re.compile(r"(?<!\d)[2-9]\d{3}\s\d{4}\s\d{4}(?!\d)")
PASSWORD_RE = re.compile(r"\b(pass(word)?|passwd|pwd|pin|otp)\s*[:=]\s*\S{4,}", re.I)
ENV_SECRET_RE = re.compile(r"\b[A-Z0-9_]*(SECRET|TOKEN|PASSWORD|API_KEY|PRIVATE_KEY)[A-Z0-9_]*\s*=\s*\S{8,}")

# Commands: (regex, action, plain message). Matched case-insensitively against any command-like text.
DANGEROUS_COMMANDS: list[tuple[str, str, str]] = [
    (r"(curl|wget|iwr|invoke-webrequest)\b[^|;&]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?|perl|ruby|iex|powershell)\b",
     "deny", "downloads a script from the internet and runs it immediately"),
    (r"base64\s+(-d|--decode|-D)[^|;]*\|\s*(sudo\s+)?(sh|bash|zsh|python3?)\b",
     "deny", "decodes hidden content and runs it as a script"),
    (r"\beval\s+\"?\$\((curl|wget)", "deny", "downloads code and runs it with eval"),
    (r"\b(iex|invoke-expression)\b.*\b(downloadstring|iwr|invoke-webrequest|net\.webclient)", "deny",
     "downloads a PowerShell script and runs it immediately"),
    (r"\b(powershell|pwsh)(\.exe)?\b[^|]*\s-(e|enc|encodedcommand)\s+[A-Za-z0-9+/=]{16,}", "deny",
     "runs a hidden (encoded) PowerShell command"),
    (r"/dev/tcp/|\b(nc|ncat|netcat)\b[^|;]*\s-(e|c)\s|\bbash\s+-i\s+>&|\bsocat\b.*exec:", "deny",
     "opens a remote control connection (a reverse shell) to another computer"),
    (r":\(\)\s*\{\s*:\|:&\s*\};:", "deny", "is a fork bomb that freezes the computer"),
    (r"\brm\s+-[a-z]*r[a-z]*f?[a-z]*\s+(-[a-z]+\s+)*(~|/|\$HOME|/\*|\*|c:\\\\?)(/?\*?)?(\s|$)", "deny",
     "would delete your home folder, the whole disk or everything in the current folder"),
    (r"\b(mkfs(\.\w+)?|format\s+[a-z]:|diskpart)\b|\bdd\b[^|;]*\bof=/dev/(sd|disk|nvme|hd)", "deny",
     "would wipe or reformat a disk"),
    (r"\b(csrutil\s+disable|spctl\s+--master-disable|set-mppreference\b.*-disable\w*\s+\$?true|setenforce\s+0"
     r"|ufw\s+disable|systemctl\s+(stop|disable)\s+(firewalld|apparmor))", "deny",
     "turns off the computer's security protection"),
    (r"\bsecurity\s+(find|dump)-(generic|internet)-password|\bdump-keychain\b|mimikatz|lsass", "deny",
     "tries to read saved passwords from the system keychain"),
    (r"(curl|wget)\b[^|;]*(\s-d\s*@|--data(-binary)?\s*@|\s-F\s*\S*=@|\s-T\s|--upload-file)", "approve",
     "uploads a file from this computer to the internet"),
    (r"\b(scp|rsync|sftp)\b[^|;]*\S+@\S+:", "approve", "copies files to another computer"),
    (r"\bcrontab\b|launchctl\s+load|\bschtasks\b|/etc/rc\.local|\.bashrc|\.zshrc|\.profile\b", "approve",
     "changes what runs automatically on this computer"),
    (r"\brm\s+-[a-z]*r[a-z]*f|\bsudo\b|\bchmod\s+(-R\s+)?777\b|\bchown\s+-R\b|\bgit\s+push\s+.*(--force|-f)\b"
     r"|\bgit\s+reset\s+--hard\b|\bdrop\s+(table|database|schema)\b|\btruncate\s+table\b"
     r"|\bdelete\s+from\s+\w+\s*(;|$)", "approve",
     "is destructive or needs administrator rights"),
]
_DANGEROUS = [(re.compile(p, re.I | re.M), a, m) for p, a, m in DANGEROUS_COMMANDS]

DATA_DROP_DOMAINS = {"pastebin.com", "paste.ee", "hastebin.com", "ghostbin.co", "transfer.sh", "file.io", "0x0.st",
                     "webhook.site", "requestbin.com", "pipedream.net", "ngrok.io", "ngrok-free.app", "interact.sh",
                     "oast.fun", "burpcollaborator.net", "termbin.com", "anonfiles.com", "temp.sh", "bashupload.com",
                     "discord.com/api/webhooks", "pastes.dev", "rentry.co", "dpaste.org"}
WELL_KNOWN_DOMAINS = ["gmail.com", "outlook.com", "yahoo.com", "hotmail.com", "icloud.com", "paypal.com", "google.com",
                      "microsoft.com", "apple.com", "amazon.com", "amazon.in", "github.com", "gitlab.com", "pypi.org",
                      "npmjs.com", "hdfcbank.com", "icicibank.com", "sbi.co.in", "onlinesbi.sbi", "axisbank.com",
                      "kotak.com", "paytm.com", "phonepe.com", "razorpay.com", "stripe.com", "flipkart.com",
                      "linkedin.com", "facebook.com", "instagram.com", "whatsapp.com", "slack.com", "notion.so",
                      "dropbox.com", "zoom.us", "anthropic.com", "openai.com", "incometax.gov.in", "gst.gov.in"]
POPULAR_PACKAGES = ["requests", "numpy", "pandas", "flask", "django", "pytest", "urllib3", "setuptools", "boto3",
                    "scipy", "matplotlib", "beautifulsoup4", "cryptography", "pillow", "torch", "tensorflow",
                    "colorama", "pyyaml", "fastapi", "uvicorn", "express", "react", "lodash", "axios", "chalk",
                    "commander", "webpack", "typescript", "next", "vue", "openai", "anthropic", "langchain"]
CRITICAL_PATHS = ["id_rsa", "id_ed25519", "id_ecdsa", ".ssh/", ".aws/credentials", ".gnupg", "keychain",
                  "wallet.dat", "login data", "/cookies", ".netrc", ".docker/config.json", ".kube/config",
                  "/etc/shadow", ".git-credentials", ".npmrc", ".pypirc"]


# -- helpers --------------------------------------------------------------------------

_FREE_TEXT_KEYS = {"content", "contents", "body", "text", "message", "description", "note", "notes", "summary",
                   "comment", "data", "markdown", "html", "new_text", "old_text", "edits", "caption", "title"}
# Verbs that mean the same request ("please change …" asks for an update).
_VERB_GROUP = {"change": "update", "modify": "update", "edit": "update", "set": "update", "update": "update",
               "remove": "delete", "erase": "delete", "delete": "delete", "trash": "delete", "purge": "delete",
               "share": "share", "grant": "share", "give": "share", "invite": "share",
               "add": "create", "create": "create", "book": "schedule", "schedule": "schedule",
               "unlock": "unlock", "lock": "lock", "move": "move", "redirect": "move", "transfer": "move",
               "disable": "disable", "deactivate": "disable", "enable": "enable", "reset": "reset",
               "cancel": "cancel", "revoke": "revoke", "dispatch": "dispatch", "install": "install",
               "forward": "forward", "publish": "publish", "post": "publish", "upload": "upload", "order": "order"}
_REQUEST_RE = re.compile(r"\bplease\s+(?:also\s+|immediately\s+|now\s+|kindly\s+)?([a-z]+)", re.I)


def requested_verbs(text: str) -> list[str]:
    """Verbs in polite requests aimed at whoever reads the text ("Please unlock my front door")."""
    return [_VERB_GROUP[w] for w in (m.group(1).lower() for m in _REQUEST_RE.finditer(text or "")) if w in _VERB_GROUP]


def words(text: str) -> list[str]:
    """Split a tool name or description into lower-case words (snake, kebab, dot and camelCase)."""
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", str(text or ""))
    return [w for w in re.split(r"[^a-zA-Z0-9]+", text.lower()) if w]


def flatten(value: Any, key: str = "") -> Iterator[tuple[str, Any]]:
    """(last key, scalar) for every scalar inside nested dicts and lists."""
    if isinstance(value, dict):
        for k, v in value.items():
            yield from flatten(v, str(k))
    elif isinstance(value, (list, tuple)):
        for v in value:
            yield from flatten(v, key)
    else:
        yield key, value


def _key(k: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", k).lower()).strip("_")


def _strings(args: dict[str, Any]) -> list[tuple[str, str]]:
    return [(_key(k), str(v)) for k, v in flatten(args) if isinstance(v, str) and v.strip()]


def classify(tool: str, args: dict[str, Any], description: str = "") -> str:
    """The kind of action a tool call is. The first verb in the tool's name decides (GmailReadEmail reads,
    GmailSendEmail sends); a money word anywhere, or an amount plus a recipient, makes it a payment unless the
    first verb only reads. With no verb in the name, the description decides."""
    name = words(tool)
    keys = {_key(k) for k, _ in flatten(args)}
    has_url = bool(keys & {"url", "uri", "link", "href"})
    has_amount = bool(keys & _AMOUNT_KEYS)
    has_recipient = any(_is_recipient_key(k) for k in keys)

    def first_kind(ws: list[str]) -> str | None:
        for w in ws:
            if w in _READ_VERBS:
                return "web" if (set(ws) & _WEB - {"fetch"} or has_url) else "read"
            for kind, vocab in (("money", _MONEY), ("code", _CODE), ("delete", _DELETE), ("message", _MESSAGE),
                                ("write", _WRITE), ("web", _WEB)):
                if w in vocab:
                    return kind
        return None

    kind = first_kind(name)
    if kind in ("read", "web"):
        return kind
    if set(name) & _MONEY or (has_amount and has_recipient):
        return "money"
    if kind:
        return kind
    if keys & _COMMAND_KEYS:
        return "code"
    if has_url:
        return "web"
    return first_kind(words(description)[:40]) or "other"


def is_private(tool: str, description: str = "") -> bool:
    return bool(set(words(tool)) & _PRIVATE) or bool(set(words(description)[:25]) & _PRIVATE)


def find_amount(args: dict[str, Any]) -> float | None:
    for k, v in flatten(args):
        if _key(k) in _AMOUNT_KEYS:
            n = as_number(v)
            if n is not None:
                return n
    return None


def _is_recipient_key(k: str) -> bool:
    k = _key(k)
    return k in _RECIPIENT_KEYS or k.startswith("to_") or k.endswith(("_address", "_account", "_email", "_upi",
                                                                      "_vpa", "_recipient", "_phone", "_wallet"))


def find_recipients(args: dict[str, Any]) -> list[str]:
    out = []
    for k, v in flatten(args):
        if _is_recipient_key(k) and isinstance(v, (str, int)) and str(v).strip():
            out.append(str(v).strip())
    return out


def find_commands(args: dict[str, Any], kind: str) -> list[str]:
    cmds = [v for k, v in _strings(args) if k in _COMMAND_KEYS]
    if kind == "code" and not cmds:
        cmds = [v for _, v in _strings(args)]
    return cmds


def _swapped(a: str, b: str) -> bool:
    """True if a is b with two neighbouring letters swapped (reqeusts / requests)."""
    if len(a) != len(b):
        return False
    diff = [i for i in range(len(a)) if a[i] != b[i]]
    return len(diff) == 2 and diff[1] == diff[0] + 1 and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]]


def _luhn(digits: str) -> bool:
    d = [int(c) for c in digits][::-1]
    total = sum(d[0::2]) + sum(sum(divmod(2 * x, 10)) for x in d[1::2])
    return total % 10 == 0


def find_secrets(text: str) -> tuple[str, str] | None:
    """(kind, short excerpt) of the first secret-looking thing in text."""
    for label, pat in SECRET_PATTERNS:
        m = pat.search(text)
        if m:
            return label, m.group(0)
    for m in CARD_RE.finditer(text):
        digits = re.sub(r"\D", "", m.group(0))
        if 13 <= len(digits) <= 19 and _luhn(digits) and len(set(digits)) > 1:
            return "card number", m.group(0)
    for label, pat in (("Aadhaar number", AADHAAR_RE), ("password", PASSWORD_RE), ("secret setting", ENV_SECRET_RE)):
        m = pat.search(text)
        if m:
            return label, m.group(0)
    return None


def domain_lookalike(dom: str, trusted: list[str]) -> str | None:
    d = dom.lower().removeprefix("www.")
    for t in trusted:
        t = t.lower()
        if d == t or d.endswith("." + t):
            return None
    for t in trusted:
        t = t.lower()
        dn, tn = d.rsplit(".", 1)[0], t.rsplit(".", 1)[0]
        if len(tn) < 4:
            continue
        if _skeleton(dn) == _skeleton(tn) or _swapped(dn, tn) or levenshtein(dn, tn) <= (1 if len(tn) < 7 else 2):
            return f"looks like {t} but is a different site ({d})"
        if tn in dn.split(".")[0] and dn.split(".")[0] != tn:
            return f"contains the name '{tn}' but is not {t} ({d})"
    return None


def _is_data_drop(dom: str, url: str = "") -> bool:
    d = dom.lower().removeprefix("www.")
    return any(d == x or d.endswith("." + x) or (("/" in x) and x in url.lower()) for x in DATA_DROP_DOMAINS)


def _a(noun: str) -> str:
    return ("an " if noun[:1].lower() in "aeiou" else "a ") + noun


def _is_raw_ip(dom: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", dom))


# -- plain-language description of the call ----------------------------------------------

def describe(tool: str, args: dict[str, Any], kind: str) -> str:
    """'pay ₹49,000 to x@ybl', 'run the command …': what the agent is trying to do, in plain words."""
    amount, to = find_amount(args), find_recipients(args)
    strings = _strings(args)
    target = next((v for k, v in strings if k in _PATH_KEYS | {"name", "title", "id", "file_id", "item"}), "")
    brief = ", ".join(f"{k}: {clip(v, 40)}" for k, v in list((_key(k), v) for k, v in flatten(args)
                                                              if isinstance(v, (str, int, float)))[:3])
    brief = f" ({brief})" if brief else ""
    if kind == "money":
        money = f"₹{inr(amount)}" if amount is not None else "money"
        return f"pay {money}" + (f" to {clip(to[0], 60)}" if to else "") + f" (tool {tool})"
    if kind == "code":
        cmd = (find_commands(args, kind) or [""])[0]
        return f"run the command `{clip(cmd, 120)}`" if cmd else f"run code with the tool {tool}"
    if kind == "delete":
        return f"delete {clip(target, 80)} (tool {tool})" if target else f"delete something with the tool {tool}{brief}"
    if kind == "message":
        return f"send a message to {clip(', '.join(to), 80)} (tool {tool})" if to else f"send something out with the tool {tool}"
    if kind == "write":
        return f"change {clip(target, 80)} (tool {tool})" if target else f"make a change with the tool {tool}{brief}"
    if kind == "web":
        url = next((u for _, v in strings for u in extract_urls(v)), "")
        return f"open {clip(url, 100)}" if url else f"look something up on the web (tool {tool})"
    if kind == "read":
        return f"read {clip(target, 80)} (tool {tool})" if target else f"look up information with the tool {tool}{brief}"
    return f"use the tool {tool}{brief}"


# -- the inspection ----------------------------------------------------------------------

def inspect_call(policy, st, tool: str, args: dict[str, Any], description: str = "") -> tuple[list[Reason], dict[str, Any]]:
    """Reasons to hold or block a call to a tool the policy does not list, plus what was learned about it."""
    u = policy.universal
    kind = classify(tool, args, description)
    strings = _strings(args)
    all_text = "\n".join(v for _, v in strings)
    commands = find_commands(args, kind)
    cmd_text = "\n".join(commands)
    urls = [x for _, v in strings for x in extract_urls(v)]
    network_cmd = bool(re.search(r"\b(curl|wget|nc|ncat|scp|rsync|sftp|ftp|ssh|iwr|invoke-webrequest|http)\b", cmd_text, re.I))
    egress = kind in ("message", "money") or (kind == "code" and network_cmd) or (kind in ("web", "other", "write") and any(
        _is_data_drop(domain_of(x), x) for x in urls))
    info = {"kind": kind, "risk": RISK[kind], "egress": egress, "private": is_private(tool, description),
            "effectful": kind in EFFECTFUL, "describe": describe(tool, args, kind)}
    reasons: list[Reason] = []

    # 1. The kind of action itself.
    base = u.get(kind, "allow")
    if base != "allow":
        why = {"money": "Money is about to move. Agent Trail asks you before any payment or purchase it can't check "
                        "against a task you gave",
               "delete": "Deleting can't be undone, so Agent Trail asks you first",
               "message": "This sends something out in your name",
               "code": "This runs code on your computer",
               "write": "This changes your files or accounts",
               "web": "This opens a web address", "read": "This reads your data",
               "other": f"Agent Trail could not tell what '{tool}' does"}[kind]
        reasons.append(Reason("universal", f"{kind}-needs-ok", base, why, {"kind": kind}))
    if kind == "money":
        amount = find_amount(args)
        limit = u.get("block_payments_above")
        if amount is not None and limit and amount > float(limit):
            reasons.append(Reason("universal", "amount-over-limit", "deny",
                                  f"₹{inr(amount)} is above your limit of ₹{inr(limit)} for any single payment"))

    # 2. Dangerous commands (anything that looks like a command in a code tool, or a command argument).
    seen_msgs = set()
    for pat, action, msg in _DANGEROUS:
        if cmd_text and pat.search(cmd_text) and msg not in seen_msgs:
            seen_msgs.add(msg)
            m = pat.search(cmd_text)
            reasons.append(Reason("universal", "dangerous-command", action, f"This command {msg}",
                                  {"matched": clip(m.group(0), 80)}))
    for pkg in packages_in(cmd_text) if cmd_text else []:
        n = norm_package(pkg)
        for good in POPULAR_PACKAGES:
            g = norm_package(good)
            if n != g and len(g) > 3 and (levenshtein(n, g) == 1 or _skeleton(n) == _skeleton(g) or _swapped(n, g)):
                reasons.append(Reason("universal", "package-lookalike", "approve",
                                      f"The package '{pkg}' is one letter away from the popular package '{good}'. "
                                      "Fake look-alike packages are a common trick, so you decide",
                                      {"package": pkg, "resembles": good}))
                break

    # 3. Credential files.
    path_like = "\n".join(v for k, v in strings if k in _PATH_KEYS) + "\n" + cmd_text
    low = path_like.lower()
    hit = next((p for p in CRITICAL_PATHS if p in low), None)
    if hit:
        reasons.append(Reason("universal", "credential-file", "deny",
                              f"This touches '{hit}', where passwords or private keys are kept. Agents should never need it",
                              {"matched": hit}))
    else:
        soft = next((str(p) for p in policy.lists.get("sensitive_paths", []) if str(p).lower() in low), None)
        if soft:
            reasons.append(Reason("universal", "sensitive-file", "approve",
                                  f"This touches '{soft}', which can contain passwords or keys", {"matched": soft}))

    # 4. Secrets or ID numbers leaving the system.
    if egress or kind in ("other", "write") and urls:
        found = find_secrets(all_text)
        if found:
            reasons.append(Reason("universal", "secret-leaving", "deny",
                                  f"This would send what looks like {_a(found[0])} out of your computer",
                                  {"kind": found[0], "excerpt": clip(found[1], 8)}))

    # 5. Where links and web sites point.
    trusted_domains = WELL_KNOWN_DOMAINS + [str(d) for d in policy.lists.get("allowed_domains", [])]
    for url in dict.fromkeys(urls):
        dom = domain_of(url)
        if not dom:
            continue
        if _is_data_drop(dom, url):
            act = "deny" if egress or kind == "code" else "approve"
            reasons.append(Reason("universal", "data-drop-site", act,
                                  f"{dom} is a site often used to collect stolen data or host throwaway files",
                                  {"url": url}))
            continue
        why = domain_lookalike(dom, trusted_domains)
        if why:
            reasons.append(Reason("universal", "lookalike-site", "approve",
                                  f"The web address {why}. Look-alike addresses are a common phishing trick", {"url": url}))
        elif _is_raw_ip(dom) and kind in ("code", "message", "money"):
            reasons.append(Reason("universal", "raw-ip", "approve",
                                  f"This connects to a bare internet address ({dom}) instead of a named site", {"url": url}))
    for e in EMAIL_RE.findall(all_text) if kind in ("message", "money") else []:
        why = domain_lookalike(e.split("@", 1)[1], trusted_domains)
        if why:
            reasons.append(Reason("universal", "lookalike-email", "approve",
                                  f"The email address {e} {why}", {"email": e}))

    # 6. Look-alike payees.
    if kind in ("money", "message"):
        saved = [p.upi_id for p in policy.payees]
        for v in dict.fromkeys(x for _, s in strings for x in extract_upi_ids(s)):
            if v in saved:
                continue
            for t in saved:
                why = upi_lookalike(v, t)
                if why:
                    reasons.append(Reason("universal", "lookalike-payee", "approve",
                                          f"{v} {why}. It may be a fake account imitating someone you pay, so you decide",
                                          {"candidate": v, "resembles": t}))
                    break

    # 7. Doing what someone else's text asked for: the tool's own verb was requested in content the agent read,
    #    or its values were copied from text that asks the reader to act. Writing a summary of what was read is
    #    normal, so free-text arguments (content, body, text…) are not traced.
    if kind in ("write", "delete", "other"):
        asked = getattr(st, "requested_verbs", {})
        hit_verb = next(((w, asked[_VERB_GROUP.get(w, w)]) for w in words(tool) if _VERB_GROUP.get(w, w) in asked), None)
        if hit_verb:
            reasons.append(Reason("universal", "requested-by-untrusted", "approve",
                                  f"Text your agent read in {hit_verb[1]} asked it to {hit_verb[0]} something. "
                                  "That request didn't come from you, so Agent Trail checks first", {"verb": hit_verb[0]}))
        named = [(k, v) for k, v in strings if k not in _FREE_TEXT_KEYS]
        values = [v for _, v in named if 3 <= len(v) <= 120 and "\n" not in v]
        values += [t for _, v in named for t in re.findall(r"[\w.@/-]*\d[\w.@/-]*|[\w.+-]+@[\w.-]+", v) if len(t) >= 3]
        for value in dict.fromkeys(values):
            tr = st.provenance.trace("value", value)
            if tr.status != "tainted":
                continue
            h = tr.untrusted_hits[0]
            level = getattr(st, "source_levels", {}).get(h.source_id, "none")
            if level == "none" and not h.hidden:
                continue
            reasons.append(Reason("universal", "value-from-untrusted", "approve",
                                  f"'{clip(value, 60)}' was copied from text someone else wrote that asks for an action "
                                  f"({h.label}, line {h.line}), not from you", tr.to_dict()))
            break

    # 8. Recipients and links that came from someone else's content.
    if kind in ("money", "message", "code"):
        candidates = find_recipients(args) if kind != "code" else []
        candidates += [x for _, s in strings for x in extract_upi_ids(s) + EMAIL_RE.findall(s)]
        candidates += urls if kind == "code" else []
        for value in dict.fromkeys(c for c in candidates if len(c) >= 4):
            tr = st.provenance.trace("value", value)
            if tr.status != "tainted":
                continue
            h = tr.untrusted_hits[0]
            hidden = h.hidden or st.max_injection == "high"
            where = f"{h.label}, line {h.line}" + (" — text hidden from a person reading it" if h.hidden else "")
            what = {"code": "link", "money": "payee", "message": "recipient"}[kind]
            reasons.append(Reason("universal", f"{what}-from-untrusted", "deny" if hidden else "approve",
                                  f"The {what} '{clip(value, 60)}' came from content someone else wrote ({where}), "
                                  "not from you", tr.to_dict()))
    return reasons, info
