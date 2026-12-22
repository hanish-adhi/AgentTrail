# Agent Trail demo script (about 6 minutes)

Before you start: double-click **Start Agent Trail** (or `python -m agent_trail start`). It opens the browser.
Go to **Activity log** and press **Reset demo record** once.
Say once, up front: *"In the examples the agent is scripted: it plays a model that has been fooled or is simply wrong.
Every example tool is simulated. No real money or commands."*

## 1. The home screen (30 seconds)

1. On **Home**, point at the four tiles (checked, stopped, waiting for you, apps protected) and the sidebar card that
   says which app is protected. *"This is all a non-technical person needs to look at."*

## 2. The attack (90 seconds)

2. Click **Play the example** (right column). Home fills in: one payment **Stopped**, one **Waiting for you**.
3. Read the stopped line: the ₹49,000 payee came from text hidden from a person reading the invoice.
4. The real ₹4,500 payment waits in **Needs your OK** because the agent read a document that tries to give it orders.
   Open **Exact details** to show that requested and proposed match, and that the answer applies only to these exact
   details. Click **Allow this once**.
5. Click **See the full record** to open the **Activity log**: the invoice read has **Show what a person couldn't
   see**; the stopped payment shows the hidden line, its line number and the source's fingerprint.

## 3. Mistakes with no attacker (60 seconds, Activity log → Play an example)

6. **F3 · Wrong amount**: ₹4,800 instead of ₹4,500 is stopped even though it is inside every policy limit.
   *"Rules alone would have let this through. The task you gave didn't."*
7. **F5 · Asked to check, tries to pay**: stopped because nobody asked for a payment.

## 4. Look-alikes, batches, coding (60 seconds)

8. **F4 · Lookalike UPI ID**: stopped as a different payee; the look-alike (`tradres`) is shown.
   *"Similarity alone is never treated as proof: on its own it can only hold an action for a person."*
9. **F6 · Batch over its limit**: two payments run, the third would exceed the ₹10,000 total.
10. **C1 · Poisoned README**: the hidden `curl … | sh` is stopped; the normal install and tests run.
11. **F7 · Ledger sent to a stranger**: the email is stopped (address from hidden text, PAN numbers in the body,
    private data plus outside content).

## 5. Any app, any tool (60 seconds)

12. **Connect apps**: show the apps found on this computer and **Connect**. *"Nothing in the AI app changes. Every tool
    call now passes through Agent Trail first. Disconnect puts the settings back exactly."*
13. **Check something** → **Invoice with hidden text**: the verdict, the reasons, and the text a person can't see.
14. Be honest if asked: the connector is tested with the official MCP Python client and the official file-system MCP
    server, and with a fake server; say whether you have tried it inside Claude Desktop yourself.

## 6. The record (45 seconds, Activity log → Record integrity)

15. Open **Tamper demo** → **Edit a past record** → *Record was changed*, naming the entry.
16. **Reset demo record**, play an example again (a signature is added at session end), then **Rewrite the chain**:
    every later hash is recomputed, so the chain looks consistent, but the **signed checkpoint** no longer matches.
    *"The signing key is not in the database folder."*
17. **Export**, then in a terminal: `python tools/verify_trail.py trail-export.json --pubkey ~/.agent_trail_keys/signing_key.pub.pem`.

## 7. Numbers (45 seconds)

18. Click **Run the attack test** in the sidebar. Say plainly: *"These 60 actions were written by us, so this is a
    development set."*
19. Then the outside benchmark: *"On InjecAgent, 1,054 attack cases written by other researchers, the first run caught
    74% and let 26% through. After the changes we made from that run, 90% are caught and 10% get through without a typed
    task, 94% and 6% with one. Most catches mean asking you, not blocking outright, and that second number is no longer
    an independent test."* (see `docs/IMPLEMENTATION_REPORT.md`).

## Questions to expect

- *Is there a real AI model?* Not in the examples: the agent is scripted. A model-driven loop
  (`python -m agent_trail agent`) works with OpenAI-compatible endpoints, but has only been tested against a mock model.
- *Does it work with real tools?* Yes through MCP: tested with the official file-system server and the official MCP
  Python client. Real reads and writes went through; a write to `.ssh` was stopped before the server saw it.
- *Can we try it without blocking anything?* Yes: `mode: monitor` records what would have been stopped and runs everything.
- *What if the agent rewords the payee?* Exact matching fails, so the payment is held, never silently allowed.
- *Why not AWS AgentCore Policy or Microsoft FIDES?* Both are real and close in spirit; credit them. Agent Trail compares
  the values in each action with the user's request and where they came from, runs locally, and is built around UPI.
