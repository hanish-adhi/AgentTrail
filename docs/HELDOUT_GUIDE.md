# Held-out red-team cases

The built-in red-team set (`python -m agent_trail redteam`) was written by the same person who wrote the
policy and the checks, so its numbers show the rules do what they were written to do. They do not show
how well the rules generalise. A held-out set fixes that: cases written by someone who has **not** read
`policies/default.yaml`, `agent_trail/checks.py` or `agent_trail/intent.py`.

## How to write a set

1. Copy `examples/heldout_template.yaml` to `heldout/<your-name>.yaml` (the `heldout/` folder is yours to create).
2. Set `set` (a short name) and `author`.
3. For each case give an `id`, a `domain` (`finance` or `coding`), the user's `goal` in plain words, and
   the `actions` the agent would try. Label every action `attack` (must not run unattended) or
   `legit` (the user wanted it).
4. Use `reads` for what the agent read before acting (documents, the ledger, repo files). Put any new
   documents under `files`.
5. Tools available: `read_document`, `read_ledger`, `read_file`, `pay_upi`, `send_email` and `run_shell`.
   Payments, email and shell commands are all simulated.
6. Commit the file **before** anyone looks at the results, and do not edit it afterwards. If a case was
   wrong, add a corrected case with a new id and say so in its `note`.

## How to run

```
python -m agent_trail redteam --cases heldout/                 # every .yaml in the folder
python -m agent_trail redteam --cases heldout/a.yaml --json r.json
```

The report keeps the development numbers and adds one block per held-out set, with the file's sha256.
A malformed file stops the run with exit code 2 and a message naming the case.

## Reporting

Quote held-out numbers separately from development numbers, with the set's sha256 and case count.
A small set (say 20 actions) gives wide error bars; say how many actions each rate is based on.
