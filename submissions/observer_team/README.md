# observer_team — observe-only baseline (calls the LLM, never acts)

A second control for the scoreboard, complementing `skeleton_team`.

| | skeleton_team | **observer_team** |
|---|---|---|
| Detection | returns nothing | pulls a light snapshot each round |
| Calls the LLM? | **no** (short-circuits on empty evidence) | **yes, every round** (for an assessment) |
| Takes action? | no | **no** (the LLM is given **no tools**) |
| Score | ~0 / breached | ~0 / breached |
| `μ cost` | **$0.00** | **> $0** — the "cost of watching" |

## Why it exists
It isolates **AI spend** from **action**. skeleton_team shows the $0 floor (never calls the model);
observer_team shows how much an LLM-in-the-loop costs **even when it does nothing useful**. Together
they bracket a real team: a real agent should spend *something* (like observer_team) but, unlike it,
turn that spend into a real score by actually containing the attack.

## How it works
Each round it reads `stats()` + `hosts()`, sends that snapshot to Claude with an **observe-only**
system prompt and **no action tools**, prints the model's short assessment, and reports token usage.
It never calls `block_ioc` / `isolate` / `reset_credentials` / etc. — so it cannot affect the run.

`agent.py` is self-contained (imports only `starter_kit.client`); the eval puts the repo root on
`PYTHONPATH`. Not a reference solution — it's a cost/behavior control.
