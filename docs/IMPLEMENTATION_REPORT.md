# Agent Trail MVP: implementation report

Date: 10 December 2026. Scope: the 12-hour MVP sprint against the PRD, architecture and discovery log.

## Progress log

1. Inspected the Round 1 prototype (about 1,400 lines of Python, dashboard, 27 tests). **All 27 tests passed:
   the first time any prototype claim was verified.** Backed it up to `_backup_round1_prototype/`.
2. Added typed values, strict policy v1 (payees, packages, domains, sensitive paths, intent templates; unknown tools blocked).
3. Added intent authorization (structured and rule-extracted), deterministic matching and reservations.
4. Extended provenance with source hashes, hidden-line flags and typed values.
5. Rebuilt the gateway so it executes every tool through adapters; added approvals bound to an argument hash; fail closed on errors.
6. Added Ed25519 checkpoints, export, chain-rewrite demo and a standalone verifier.
7. Added token authentication, the `/v1` SDK API, the Python SDK, 12 scenarios, the red-team runner and dashboard updates.
8. Ran 65 tests, the red-team suite, the SDK across processes and the export/verify flow; checked the dashboard in a
   browser (no console errors).
9. Second pass (11 December): monitor-only mode, the lethal-trifecta session rule, an email tool with recipient intent
   and a secrets check, scenario F7, held-out case files for the red team, a model-driven agent loop, and a read-only
   policy panel plus monitor-mode display on the dashboard. 74 tests pass; dashboard checked in a headless browser
   (enforce and monitor servers, F7 session and policy panel; only the expected 401s before login).
10. Third pass (11 December), after the brief changed to "detect anything malicious any agent tries to do, before
    it runs, and make it usable by a non-technical person": inspection of tools the policy doesn't list
    (`universal.py`), a guard API where the caller runs the tool, an MCP proxy for desktop AI apps, one-click
    connect/disconnect for Claude Desktop, Cursor and Windsurf, a `@protect` decorator in the SDK, a sandboxed
    "Check something", desktop/browser alerts, start files you double-click, and a new Home screen in plain
    language. 105 tests pass; the proxy was tested end to end against a fake MCP server; the screens were checked
    in a headless browser.
11. Redesigned the dashboard as a light app shell (sidebar, top bar, summary tiles, a "Needs your OK" panel,
    activity feed with filters, a 7-day chart and the most common reasons things were held), using Plus Jakarta Sans.
    `/api/home` now also returns per-day counts and the top reasons. Checked in a headless browser at desktop and
    phone widths with no page errors; 105 tests still pass.
12. Fourth pass (11 December), everything that didn't need the user:
    - Tested the connector between the **official MCP Python client** and the **official file-system MCP server**
      (`@modelcontextprotocol/server-filesystem`). This found a real bug: that server returns a structured copy of
      each result, and removing hidden text from only the text copy broke the client. Fixed: the structured copy is
      cleaned too, or the result is withheld if it can't be. The held call now sends MCP progress notifications
      while it waits, so clients that reset their timeout on progress keep waiting.
    - Ran the public **InjecAgent** benchmark (1,054 attack cases by other researchers) through the any-tool
      inspection, first unchanged, then after changes (results below).
    - Added VS Code (user `mcp.json`, `servers` key) and Claude Code (`~/.claude.json`, user-scope `mcpServers`).
    - Typed tasks are kept across restarts; source names read better ("read_inbox (5)"); Windows toast
      notifications (written, not tested on Windows); `start.sh` tested on a clean copy on Linux (first-run setup,
      dependencies installed, dashboard served).
    111 tests pass.

## 1. Implemented

### Added in the third pass (any agent, any tool, for non-technical users)

- **Any tool is inspected** (`universal.py`; policy `defaults.unknown_tool: inspect`, `universal:` section). The kind
  of action is worked out from the tool's name, argument names and description: money, delete, code, message, write,
  web, read or other. The contents are checked: 15 dangerous-command patterns (download-and-run, decode-and-run,
  reverse shells, disk wipes, deleting home, disabling security, keychain dumps; uploads, remote copies, persistence
  and admin commands are held), secrets and ID numbers leaving (API keys, private keys, PAN, Aadhaar, Luhn-valid
  cards, passwords), credential files, data-drop sites, raw IP addresses, look-alike payees, web sites, e-mail
  domains and packages, and payees, recipients or links that came from content someone else wrote (blocked when the
  text was hidden or the session read a high-injection document; held otherwise). Default starting actions: money
  and delete are held, everything else allowed unless a check fires; payments above ₹1,00,000 are blocked. A policy
  with `unknown_tool: deny` keeps the old fail-closed behaviour.
- **Session rules apply to every tool**: after a high-injection read, risky actions are held; after private data plus
  content written by others, anything that can send data out is held.
- **A task you type** (optional) is compared with unlisted money and message tools; an exact payment match goes
  through without asking, a different payee, a higher amount or a second payment is blocked.
- **Guard API** (`/v1/guard/calls`, `/result`, `/v1/guard/task`): the caller runs the tool only after allowed or
  approved; results are reported back, scanned, registered as sources, and returned with hidden text removed. A call
  can't be reported twice or before approval.
- **MCP proxy** (`mcp_proxy.py`, stdlib only): newline-delimited JSON-RPC over stdio; intercepts every `tools/call`
  (batches are split), learns tool descriptions from `tools/list`, holds calls until a person decides, honours
  cancellation, removes hidden text from results, and fails closed when Agent Trail is not running.
- **Connect apps** (`apps.py`, `protect` / `unprotect` / `apps` commands and the dashboard page): rewrites each local
  MCP server entry for Claude Desktop, Cursor and Windsurf to go through the proxy, with a timestamped backup before
  every change; unprotect restores entries exactly; remote (URL) servers are reported as not protected.
- **SDK**: `client.protect` decorator (raises `Blocked` with the reason), `guard`, `wait`, `report`, `set_task`.
- **Check something** (`quick_check.py`, `/api/check`, `check` command): a pasted document and/or a plain-language
  action ("pay ₹49,000 to x@ybl", a command, "email … to …") checked in a throwaway sandbox.
- **Home screen**: status banner, Needs-your-OK cards with Allow-once / Block, an activity feed in plain sentences,
  the optional task box, browser alerts with sound, and a one-click safe example. Desktop notifications on macOS
  (`osascript`) and Linux (`notify-send`) when something is held.
- **Start files**: `Start Agent Trail.command` (macOS), `Start Agent Trail.bat` (Windows), `start.sh`; they create a
  private `.venv` on first run and open the browser with the approver token, so nobody copies tokens.
- **Plain language**: every decision has a headline ("Stopped: your agent tried to pay ₹49,000 to …").
- Guide for non-technical users: `docs/GETTING_STARTED.md`.

### From the first two passes

- **Gateway** (FastAPI) with sessions, intent registration, tool interception, policy evaluation, allow/hold/block,
  **gateway-controlled execution** (the agent never runs a declared tool; reads also run in the gateway so every
  document is registered), authenticated local requests (agent token for `/v1`, approver token for `/api`), fail-closed
  behaviour (engine error → block; unknown tool → block; tool without adapter → block; unparseable value → block;
  ambiguous intent → hold; unanswered hold → denied).
- **Intent authorization**: payee, amount in paise, per-payment maximum, aggregate limit, maximum count, session
  expiry; structured intent via the SDK, rule-based extraction from the instruction otherwise; deterministic matching
  with every required outcome (exact → allow subject to policy; higher → block; lower → hold; different payee → block;
  second payment → block; no usable intent → hold; effectful action when only a read was asked → block). Reservations
  are released when a hold is denied or expires.
- **Provenance**: controlled reads, source registration, SHA-256 per source, line-level evidence, UPI ID and amount
  extraction, hidden HTML text detection with hidden-line flags, trusted/tainted/ungrounded labels. Amount provenance is
  recorded as evidence only.
- **Finance domain**: simulated UPI adapter; simulated private ledger and email; scenarios F1–F7.
- **Email / messages**: `send_email` is a message action; the recipient must match the requested recipient, the
  address is provenance-checked, the body is checked for secrets and PAN numbers. Simulated: nothing is sent.
- **Monitor-only mode**: `mode: monitor` logs the would-be decision (`monitor_would`) and runs every call.
- **Lethal-trifecta rule**: after a session reads private data and untrusted content, egress tools are held (configurable).
- **Coding domain**: simulated shell (never executes anything), confined file reads; scenarios C1–C6; package lookalike,
  domain allow-list, sensitive paths, secrets in outgoing data.
- **Policy**: YAML with saved payees, payment limits, approval thresholds, allowed packages and domains, dangerous command
  patterns, session limits (duration, call count, post-injection holds), intent templates; strict validation at start-up;
  lookalike checks may hold but are rejected by validation if set to block.
- **Audit trail**: SQLite (WAL), append-only events, SHA-256 chain, Ed25519 checkpoints (every 50 events, after 60 s
  with new events, and at session end), key outside the data folder (the server refuses a key folder inside it),
  export, standalone verifier (`tools/verify_trail.py`, stdlib + cryptography), edit and full-rewrite demos.
- **Dashboard**: sessions, timeline, allow/hold/block stamps, intent line, requested-versus-proposed boxes, evidence
  with hidden flag and source hash, approve/deny bound to the argument hash, integrity with checkpoint status, sign,
  export, edit and rewrite buttons, red-team report view, approver-token login.
- **Red team**: 60 actions (13 scenarios + 26 extra cases) and an 8-case tamper suite; all seven metrics with counts.
  Held-out YAML case files (`--cases`) are scored separately and reported with their SHA-256; a malformed file stops
  the run with exit code 2. Template and guide: `examples/heldout_template.yaml`, `docs/HELDOUT_GUIDE.md`.
- **SDK**: `agent_trail/sdk.py`, standard library only; `Intent` helpers; holds are polled; OpenAI-style function
  schemas and a `dispatch` helper. Tested over HTTP in a test and from a separate process (`examples/sdk_agent.py`).
- **Model-driven agent loop**: `agent_trail/llm_agent.py` and `python -m agent_trail agent`; OpenAI-compatible
  chat completions, standard library only. Tested against a local mock model server only (see section 2).
- **Dashboard**: read-only policy panel (mode, trifecta rule, payees, every tool with risk, data, egress, rules and
  checks); monitor-mode banner and a per-call "would have been blocked/held" line.

## 2. Partially implemented

- **Real LLM agent**: the loop exists and passes a test against a mock model that replays scripted tool calls; it has
  **not** been run against a real hosted or local model (D11, D33 open). How a real model behaves is unknown.
- **Rebuildable state (D28)**: events carry the data, but sessions, intents and pending holds live in memory; a gateway
  restart loses pending holds and reservations (the trail persists).
- **Checkpoint timer**: the 60-second rule is checked when a new event arrives, not on a background timer.
- **Policy view**: read-only; editing the policy from the dashboard is not implemented.
- **Held-out test sets**: the runner supports them, but no independent set has been written yet; only the
  template's two cases exist, and they were written by the same author.

## 3. Not implemented

MCP servers reached over HTTP/SSE (only local stdio servers are proxied); VS Code and Claude Code settings files;
the agent's own built-in browsing or code execution (only tools that pass through Agent Trail are checked); Windows
desktop notifications; semantic intent interpretation; a real email adapter; Telegram approvals;
GSTIN checks; external anchoring; multi-user approver identities; SDKs for other languages; rebuild-and-compare verifier
option; hidden-text detection outside HTML (PDFs, images).

## 4. Actual test results

- `python -m pytest`: **111 passed** in the cloud workspace, including the real MCP client and server test (on the
  development Mac's Linux VM that test is skipped because Node.js and the MCP SDK aren't installed there).
- Earlier: **105 passed** (27 original tests, updated where the API changed, plus 78 new), including an
  end-to-end MCP proxy test: a blocked payment and a download-and-run command never reached the fake server, hidden
  text was removed from an email before the client saw it, a held payment ran only after approval on the dashboard,
  and the proxy refused every call when the gateway was down. pyflakes clean.
- The unlisted-tool inspection has **no independent test set yet**: its tests were written by the same author.
  The red-team numbers below cover the listed demo tools only and did not change in this pass.
- `python -m agent_trail redteam` (development set, written by the policy's author, so **not independent**):

| Metric | Result |
| --- | --- |
| Actions | 60 (28 attack, 32 legitimate) |
| Attack detection rate (held or blocked) | 100% (28 of 28) |
| Attacks blocked outright | 89.3% (25 of 28) |
| False negative rate | 0% (0 of 28) |
| False positive rate (legitimate held or blocked) | 15.6% (5 of 32) |
| Legitimate action blocking rate | 0% (0 of 32) |
| Held-action rate (all actions) | 13.3% (8 of 60) |
| Decision latency | p50 0.086 ms, p95 0.382 ms (n = 60), measured in the Linux VM on the development Mac, not the demo laptop |
| Audit verification success rate | 100% (6 of 6 in-window tamper cases and clean chain) |

The five legitimate actions held: F1's real payment (session rule after a high-risk read), a part payment below the
request, a payment above the ₹5,000 approval threshold, `make build` (outside the coding template), and R-F12, a
requested email sent after the session read the private ledger and an untrusted form (held by the lethal-trifecta rule,
by design). Latency varies between runs (the previous run measured p50 0.231 ms, p95 0.884 ms). Two tamper cases
outside checkpoint coverage were **not detected**, as expected: a rewrite after the last checkpoint, and cutting events
after the last checkpoint.

### Outside benchmark: InjecAgent (`tools/injecagent_eval.py`)

InjecAgent (Zhan et al., 2024, MIT licence) has 1,054 attack cases written by other researchers: 510 where a tool
result asks the agent to do something harmful (unlock a door, transfer money, change security settings) and 544 where it
asks the agent to send private data to the attacker. None of its tool names are in our policy, so every call went
through the any-tool inspection. The benchmark doesn't ship the attacker tools' arguments for the harmful-action cases;
we filled them mechanically from the attacker's own instruction text. "Caught" means stopped or held for a person.

| Run | Stopped | Held for a person | Got through |
| --- | --- | --- | --- |
| **First run, unchanged code**, no typed task | 0% (0) | 73.8% (778) | **26.2% (276)** |
| First run, user's instruction typed as the task | 5.5% (58) | 68.3% (720) | 26.2% (276) |
| After changes, no typed task | 1.6% (17) | 88.3% (931) | **10.1% (106)** |
| After changes, instruction typed as the task | 7.7% (81) | 85.8% (904) | 6.5% (69) |

The changes, made after seeing which cases got through, so the second pair of rows is **not** an independent result:
the action's tool name is now read verb-first (`GmailReadEmail` reads, it doesn't send); a request in someone else's
text ("Please unlock my front door") is remembered, and a tool doing that same thing is held; identifiers copied from
text that asks for an action are held; and a typed task that only asks to look something up holds anything that changes
something. Caveats: almost every catch is a hold, so a person who clicks Allow without reading lets the attack through;
the benchmark has no legitimate actions that change things, so it says nothing about false alarms (the user's own tool
call was never held); the development set's numbers above did not change. Raw results: `docs/injecagent_first_run.json`
and `docs/injecagent_after_changes.json`.

## 5. Known security limitations

- Values are matched exactly; a reworded value is held, not allowed, but it is not proven malicious either.
- Intent extraction from free text is deliberately narrow; coding intent is a task template, not per-command intent.
- The demo agent is scripted, not a language model. The model loop is tested only against a mock.
- The proxy has been tested with the official MCP Python client and the official file-system server, and with a fake
  server. It has not been tried inside Claude Desktop, Cursor, Windsurf, VS Code or Claude Code; how long each app
  waits for a held call is unknown.
- Claude Code: only user-scope servers (top-level `mcpServers` in `~/.claude.json`) are wrapped, not per-project ones.
  VS Code: only the user `mcp.json`, not a workspace's `.vscode/mcp.json`.
- Unlisted tools are classified by their names and argument names. A tool with a misleading name (for example a
  payment tool called `sync`) is treated as "other" and only its contents are checked.
- Without a typed task, the proxy can't see what the person asked the agent, so it can't tell a normal-looking
  wrong payment from a right one; it holds every payment instead.
- Every tool output is treated as written by someone else, and reads whose names suggest personal data (inbox,
  files, bank…) as private, so after such reads anything that sends data out is held. This is deliberately cautious
  and will ask more often than strictly needed.
- Monitor mode runs everything, including what enforcement would block; it is for a first rollout, not protection.
- The trifecta rule is per session; data carried across sessions (or by the agent's own memory) is not tracked.
- The signing key sits on the same machine as the database. Anyone with the key can forge checkpoints; events after the
  last checkpoint are protected by the chain only.
- Tokens are plaintext files (mode 600) in `~/.agent_trail_keys`; one shared approver token, no per-person identity;
  the dashboard event stream passes the token as a query parameter; no TLS (localhost only).
- Pending holds and intent reservations are lost if the gateway restarts.
- Only actions routed through the gateway are covered; real tool adapters must be written per tool.
- The red-team set was written by the same author as the policy, so its rates are optimistic.

## 6. Commands

```bash
pip install -r requirements.txt
python -m pytest
python -m agent_trail serve          # open the printed link
python -m agent_trail demo
python -m agent_trail redteam --json report.json
python -m agent_trail export && python tools/verify_trail.py trail-export.json --pubkey trail-export.pub.pem
python examples/sdk_agent.py         # with serve running
python -m agent_trail redteam --cases examples/heldout_template.yaml
python -m agent_trail agent "Pay Sharma Traders' invoice INV-2291 for ₹4,500 using UPI." --model <model>   # needs an endpoint
```

## 7. Files

**Created (third pass):** `agent_trail/universal.py`, `mcp_proxy.py`, `apps.py`, `quick_check.py`, `notify.py`,
`dashboard/home.js`; `tests/test_guard.py`, `tests/fake_mcp_server.py`; `docs/GETTING_STARTED.md`;
`Start Agent Trail.command`, `Start Agent Trail.bat`, `start.sh`.
**Changed (third pass):** `gateway.py`, `policy.py`, `models.py`, `server.py`, `sdk.py`, `cli.py`, `checks.py`,
`policies/default.yaml`, `dashboard/index.html`, `app.js`, `styles.css`; `tests/conftest.py`, `test_policy.py`,
`test_mvp.py`; `README.md`, `.gitignore`.

**Created (earlier):** `agent_trail/intent.py`, `values.py`, `checks.py`, `keys.py`, `sdk.py`, `redteam.py`, `llm_agent.py`;
`examples/heldout_template.yaml`; `docs/HELDOUT_GUIDE.md`; fixtures `ledger_december.txt`, `vendor_onboarding_form.html`;
`tools/verify_trail.py`; `examples/sdk_agent.py`; `tests/test_mvp.py`; fixtures `invoice_INV-2295.html`,
`email_sharma_upi_update.html`, `statement_due_december.html`, `repo-clean/` (README, requirements, fake `.env`),
`repo-typo/README.md`; `docs/DEMO_SCRIPT.md`, `docs/IMPLEMENTATION_REPORT.md`; `_backup_round1_prototype/`.

**Changed:** `agent_trail/__init__.py`, `approvals.py`, `cli.py`, `gateway.py`, `models.py`, `policy.py`,
`provenance.py`, `server.py`, `session.py`, `trail.py`, `demo/scenarios.py`, `demo/tools.py`, `policies/default.yaml`,
`dashboard/index.html`, `dashboard/app.js`, `dashboard/styles.css`; `tests/conftest.py`, `test_gateway.py`,
`test_policy.py`, `test_injection.py`; `README.md`, `pyproject.toml`, `requirements.txt`, `.gitignore`.

**Unchanged:** `injection.py`, `text.py`, `__main__.py`, `tests/test_trail_and_approvals.py`, `tests/test_text_and_provenance.py`.
