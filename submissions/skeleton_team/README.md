# skeleton_team — baseline / control

This is the **unmodified starter-kit skeleton**, submitted as a baseline so the eval scoreboard
has a floor to compare real teams against.

- **What it does:** nothing. `gather_evidence` (in `starter_kit/skeleton_agent.py`) returns no
  evidence, so the agent never takes a containment action.
- **Expected score:** ~0 — the attacker runs unopposed and breaches. A real team's agent should
  beat this on every seed.
- **Not a solution.** It's the "did nothing" control, useful for sanity-checking the harness and
  for reading the `μ cost` column (a baseline AI spend for the react loop with no decisions).

`agent.py` is a thin wrapper that calls `starter_kit.skeleton_agent.main`; all behavior lives in
the starter kit.
