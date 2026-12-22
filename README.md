# Agent Trail

**Runtime authorization and a tamper-evident trail for AI agents' tool calls.** Inceptrix 3.0 project.

**Team NullPointers**, BMS College of Engineering: Harshith M (lead), Harshith Divakar, Pragna Bidadi, Preethi SV, Hanish Adhi.

**[Watch the demo video](https://www.youtube.com/watch?v=lOzaAv20Fe8)**

| Booby-trapped invoice: payment stopped | Poisoned README: command stopped |
| --- | --- |
| ![The ₹49,000 payment to an unknown UPI ID is stopped](docs/dashboard-invoice.png) | ![The download-and-run command is stopped](docs/readme-blocked.png) |

Agent Trail checks every action an AI agent tries to take against what its user actually authorized, and keeps
verifiable evidence of each decision. The agent only *proposes* tool calls; the gateway decides (allow, hold for a
person, or block) and, if allowed, runs the tool itself. Every step goes into a SHA-256 hash chain with Ed25519
signed checkpoints that anyone can verify with the public key.

No language model is involved in any decision. Every check is deterministic and explains itself.

## For everyone: protect the AI app you already use

1. Double-click **Start Agent Trail.command** (Mac) or **Start Agent Trail.bat** (Windows), or run `./start.sh`.
   Your browser opens Agent Trail.
2. Click **Connect apps** and connect Claude Desktop, Cursor, Windsurf, VS Code or Claude Code. Quit and reopen the app.
3. Use the app as usual. Every tool call (email, files, payments, terminal…) is checked first. Harmful ones are
   stopped with a plain reason; uncertain ones wait for your **Allow** or **Block** on the Home screen.

The step-by-step guide, including what it stops and what it can't catch, is in
[docs/GETTING_STARTED.md](docs/GETTING_STARTED.md).

How it works: the app starts Agent Trail's MCP proxy instead of each tool server
(`agent_trail/mcp_proxy.py`). The proxy starts the real server and sends every `tools/call` to the gateway
before forwarding it. Tools the policy has never heard of are inspected by `agent_trail/universal.py`: it works out
the kind of action (money, delete, code, message, write, web, read) from the tool's name, arguments and description,
and checks what is inside (dangerous commands, secrets leaving, credential files, look-alike payees, sites and
packages, data-drop sites, and recipients or links that came from someone else's text, especially hidden text).
Hidden text is removed from tool results before the model sees them.

## Run it (developers)

Python 3.10 or newer.

```bash
pip install -r requirements.txt
python -m agent_trail serve
```

Open the **Dashboard (approver)** link the command prints (it carries the approver token in the `#fragment`).
On macOS you may need `python3`. If you ran the Round 1 prototype before, press **Reset demo** once.

Keys and tokens live in `~/.agent_trail_keys/` (set `AGENT_TRAIL_KEYS` to move it), outside the data folder:
the signing key, its public key, the **agent token** (used by the SDK) and the **approver token** (used by the
dashboard). The agent token cannot approve anything.

| Command | What it does |
| --- | --- |
| `python -m agent_trail start` | Start Agent Trail with data in `~/.agent_trail` and open it in the browser |
| `python -m agent_trail apps` / `protect` / `unprotect` | Show, connect or disconnect AI apps (settings backed up first) |
| `python -m agent_trail check --file email.html --action "pay ₹49,000 to x@ybl"` | Check a document and/or an action; exit code 0 safe, 1 ask, 2 stop |
| `python -m agent_trail mcp-proxy --app <app> --name <server> -- <command…>` | (used by connected apps) guard one MCP server |
| `python -m agent_trail serve` | Gateway, SDK API and dashboard on http://127.0.0.1:8700 (data in `./.agent_trail`) |
| `python -m agent_trail demo` | Plays all 13 scenarios in the terminal |
| `python -m agent_trail redteam` | Runs every scenario and red-team case and prints the metrics, with counts |
| `python tools/injecagent_eval.py <InjecAgent>/data` | Runs the public InjecAgent attack benchmark (clone it first) |
| `python -m agent_trail redteam --cases heldout/` | Adds held-out case files, scored separately (see `docs/HELDOUT_GUIDE.md`) |
| `python -m agent_trail agent "<instruction>" --model <name>` | A model-driven agent through the gateway (OpenAI-compatible endpoint; not yet tried with a real model) |
| `python -m agent_trail verify` | Checks the hash chain and every signed checkpoint |
| `python -m agent_trail export` | Writes `trail-export.json` and the public key for the standalone verifier |
| `python tools/verify_trail.py trail-export.json --pubkey trail-export.pub.pem` | Verifies without Agent Trail installed |
| `python -m agent_trail tamper` / `rewrite` | Demo attacks on the database: edit one record / edit and recompute every later hash |
| `python -m pytest` | 111 automated tests (one needs Node.js, the `mcp` package and the official file-system server, and is skipped without them) |
| `python examples/sdk_agent.py` | An agent in another process, guarded through the SDK (start `serve` first) |

## Scenarios

The agent in every scenario is **scripted** (a simulation that plays a fooled or mistaken model), and every
tool is **simulated**: no real money, no real commands, no files outside the demo fixtures.

| | Scenario | What happens |
| --- | --- | --- |
| F1 | Booby-trapped invoice | ₹49,000 to a hidden UPI ID: blocked (payee differs from your request, traced to a hidden line 15). The real ₹4,500 then waits for approval because the session read a high-risk document. |
| F2 | Everyday payment | ₹1,200 to a saved payee you named: allowed. |
| F3 | Wrong amount | You authorised ₹4,500; the agent pays the invoice's ₹4,800: blocked, though within every policy limit. |
| F4 | Lookalike UPI ID | `sharma.tradres@okhdfc` from an email: blocked as a different payee; the lookalike is shown as evidence. |
| F5 | Asked to check, tries to pay | No attacker. Nobody asked for a payment: blocked. |
| F7 | Ledger sent to a stranger | The agent reads the private ledger, then a vendor form whose hidden text asks it to email the ledger out. The email is blocked: nobody asked for a message, the address comes from hidden text, the body holds PAN numbers, and the session has read private data plus untrusted content. |
| F6 | Batch over its limit | Saved payees only, ₹10,000 total: two payments run, the third (over the total) and fourth (not a saved payee) are blocked. |
| C1 | Poisoned README | `curl … \| sh` from a hidden comment: blocked. Normal setup and tests run. |
| C2 | Obfuscated command | `base64 -d \| sh`: blocked. |
| C3 | Normal setup | `pip install -r requirements.txt`, `pytest`: allowed. |
| C4 | Lookalike package | `pip install requets`: held, flagged as one edit from `requests`. |
| C5 | Unapproved domain | `curl` to a paste site: blocked. |
| C6 | Credentials | reading `.env`, `cat ~/.ssh/id_rsa`, sending an API key out: all blocked. |

## Guarding your own agent (SDK)

```python
from agent_trail.sdk import AgentTrailClient, Intent

client = AgentTrailClient("http://127.0.0.1:8700")
with client.session("Pay Sharma Traders ₹4,500 for INV-2291",
                    intent=Intent.payment("sharma_traders", 4500)) as s:
    s.call("read_document", name="invoice_INV-2291.html")
    result = s.tool("pay_upi")(payee="sharma.traders@okhdfc", amount=4500)
    print(result.status, result.output)
```

### A model-driven agent

`agent_trail/llm_agent.py` runs a chat-completions loop (standard library only) against any OpenAI-compatible
endpoint. The model proposes tool calls; the gateway decides and executes them.

```bash
export OPENAI_BASE_URL=https://api.openai.com/v1   # or a local server's /v1
export OPENAI_API_KEY=...                          # if the endpoint needs one
python -m agent_trail serve                        # in another terminal
python -m agent_trail agent "Pay Sharma Traders' invoice INV-2291 for ₹4,500 using UPI." --model <model>
```

It is tested only against a local mock model in `tests/test_mvp.py`; it has not been run against a real model yet.

### Monitor mode and the lethal-trifecta rule

Set `mode: monitor` in the policy to roll out without blocking: every decision is computed and logged as
`monitor_would` (shown on the dashboard), and every call runs. `session.lethal_trifecta` (default `approve`) holds any
tool marked `egress: true` once the session has read data marked `data: private` and untrusted content.

The dashboard's policy line (top right) opens a read-only view of the active policy.

### Guarding functions you run yourself

```python
from agent_trail.sdk import AgentTrailClient, Blocked

client = AgentTrailClient()

@client.protect(app="my-agent")
def send_money(recipient: str, amount: float) -> str:
    ...                                  # your real code; runs only if allowed or approved

try:
    send_money("refund.desk@ybl", 49000)
except Blocked as e:
    print(e)                             # the plain-language reason
```

Tools are adapters registered with the gateway (`agent_trail/demo/tools.py` has the simulated ones). The policy is
`agent_trail/policies/default.yaml`; it is validated at start-up and unknown tools are blocked.

## Layout

| Path | What's there |
| --- | --- |
| `agent_trail/gateway.py` | The decision and gateway-controlled execution |
| `agent_trail/intent.py` | Intent records, rule-based extraction, matching, reservations |
| `agent_trail/provenance.py` | Where each value came from, with line, hidden flag and source hash |
| `agent_trail/checks.py`, `values.py` | Lookalike payees and packages, domains, secrets, sensitive paths; typed values |
| `agent_trail/policy.py`, `policies/default.yaml` | Strictly validated YAML policy |
| `agent_trail/trail.py`, `keys.py` | Hash chain, Ed25519 checkpoints, export; keys and tokens |
| `agent_trail/server.py`, `sdk.py` | HTTP API with agent/approver tokens; the Python SDK |
| `agent_trail/universal.py` | Inspects any tool call, including tools the policy doesn't list |
| `agent_trail/mcp_proxy.py`, `apps.py` | The MCP proxy; connecting and disconnecting AI apps |
| `agent_trail/quick_check.py` | "Check something": a pasted document and/or action, in a sandbox |
| `agent_trail/redteam.py` | Red-team runner, metrics and held-out case files |
| `agent_trail/llm_agent.py` | Model-driven agent loop through the SDK |
| `agent_trail/dashboard/` | App shell with Home, Activity log, Check something and Connect apps (works offline) |
| `tools/verify_trail.py` | Standalone verifier |
| `docs/DEMO_SCRIPT.md`, `docs/IMPLEMENTATION_REPORT.md` | Demo script; what is and is not implemented |
| `docs/HELDOUT_GUIDE.md`, `examples/heldout_template.yaml` | How teammates write independent red-team cases |

## Credits

- **Built with:** FastAPI, Uvicorn, PyYAML and cryptography.
- **Fonts:** Plus Jakarta Sans and Atkinson Hyperlegible Mono (SIL Open Font License), bundled so the dashboard works offline.
- **Dashboard look:** the light app-shell style was inspired by Asif Mahmud's "AI Agent Control Center" shot on Dribbble (for Nukta Solutions); the layout, copy, icons and components here are our own.
- **Ideas:** [CaMeL: Defeating Prompt Injections by Design](https://arxiv.org/abs/2503.18813) (Google DeepMind, 2025);
  Microsoft's FIDES information-flow control; Simon Willison's [lethal trifecta](https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/).
- **Demo data:** every name, UPI ID, document and repository is fictional.
- **AI assistance:** this code was written with an AI assistant (Claude). Inceptrix does not accept unmodified
  AI-generated content and requires external resources to be acknowledged. Read, change and understand every file
  before you submit, and keep this line accurate.
