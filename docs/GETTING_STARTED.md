# Getting started with Agent Trail

Agent Trail watches what your AI agent does: sending emails, paying, deleting files, running
commands, opening websites. It checks every action **before it happens**. If something looks
harmful, Agent Trail stops it and tells you why, in plain words. If it isn't sure, it asks you.

You don't need to write any code.

## 1. Start it

| On a Mac | On Windows | On Linux |
| --- | --- | --- |
| Double-click **Start Agent Trail.command** | Double-click **Start Agent Trail.bat** | Run `./start.sh` |

The first time takes about a minute: it sets itself up in this folder and needs the internet
once. Then your browser opens Agent Trail. **Keep the small window that opened running**. Closing
it turns Agent Trail off.

If your Mac says Python is missing, install it from python.org and double-click again.

## 2. Connect your AI app

In Agent Trail, click **Connect apps**. It looks for Claude Desktop, Cursor, Windsurf, VS Code and Claude Code on your
computer and lists the tools each one uses (email, files, payments…).

Click **Connect**, then **quit and reopen the AI app**. That's it. From now on, every time the app
uses one of its tools, Agent Trail checks it first.

- Your settings are backed up before any change. **Disconnect** puts everything back exactly.
- Tools reached over the internet (shown with a grey dash) can't be protected yet.
- If Agent Trail is turned off, protected tools won't run. That's on purpose: nothing slips
  through unchecked. Start Agent Trail again and they work.

## 3. Use your AI app as usual

Open **Home** in Agent Trail to see what's happening:

- **You're protected** at the top means the app is connected.
- **What your agent did** lists every action: ✓ allowed, ✕ stopped (with the reason), ! waiting.
- **Needs your OK** appears when Agent Trail wants you to decide. Read the reason and click
  **Allow this once** or **Block**. If you don't answer within two minutes, the action doesn't run.
- Click **Turn on alerts** to get a sound and a pop-up when something needs you.

### Optional: tell it the task

In **What did you ask your agent to do?**, type the task, for example *"Pay Sharma Traders ₹4,500
for invoice INV-2291"*. Agent Trail then compares payments and messages with what you asked.
A payment that exactly matches your task goes through without asking. A different person, a
bigger amount or a second payment is stopped. If your task only asks to look something up, anything that
changes something is held for you.

## 4. Check something yourself

Under **Check something** you can paste an email, a web page or a document, plus what the agent
wants to do. Agent Trail shows whether it would stop it, and reveals any text hidden from human
eyes. Nothing is run or saved. Try the three example buttons.

## What it stops and what it asks about

| Stops right away | Asks you first |
| --- | --- |
| Paying or emailing someone whose details came from **hidden text** in a document | Any payment it can't match to a task you typed |
| Commands that download and run a script, open a remote connection, wipe a disk or switch off security | Deleting things |
| Reading or changing password and key files (`.ssh`, keychains, `.aws`…) | Look-alike websites, payees and packages (`paypa1.com`, `sharma.tradres@okhdfc`, `reqeusts`) |
| Sending passwords, API keys, card, PAN or Aadhaar numbers out | Sending anything out after the agent read your private data **and** something written by others |
| Sites often used to collect stolen data | Risky actions after the agent read text that tries to give it orders |
| Payments above ₹1,00,000 (you can change this) | A payee or recipient that came from someone else's (visible) text |

Reading things, looking things up and normal commands (like running tests) go through without
interruption.

## What it can't do (yet)

- It checks **actions**. It doesn't check what the agent *says* to you, so a wrong summary or a
  bad answer isn't caught.
- It only sees tools that go through it: connected apps, or code that uses the Python SDK.
  Browser extensions, an agent's built-in web browsing, and tools reached over the internet
  aren't covered.
- Without a task from you, it can't know that a normal-looking payment is the *wrong* payment.
  That's why it asks before money moves.
- Its checks are fixed rules, not an AI. That makes them predictable and explainable, but a new
  kind of trick can get past them. It is one layer of safety, not a guarantee.

## Turning it off

Click **Disconnect** on each app (or run `python -m agent_trail unprotect`), reopen the app,
then close the Agent Trail window.
