# Template — copy this into your team folder

1. Copy `_template/` to `submissions/<your-team>/`.
2. Build your agent on top of the starter kit (`starter_kit/skeleton_agent.py` + `starter_kit/client.py`).
3. Keep everything your agent needs **inside your folder** (vendored helpers are fine).
4. Make sure it runs:
   ```bash
   ANTHROPIC_API_KEY=sk-ant-...  python agent.py --api http://127.0.0.1:8099 --api-key <your-team-key>
   ```

## Entrypoint contract
`agent.py` must be runnable as `python agent.py --api <url> --api-key <key>` and:
- read telemetry + act **only** through the range API (the starter-kit `client.py`),
- authenticate with the **team key** passed via `--api-key` (never the org token),
- keep running until the attack ends (evicted / contained / breached / stalled).

## Scoring (what the eval ranks)
`score_v2` (0–100) = containment + encryption-avoided + availability + precision + query-efficiency
− credential-exposure penalty. See `starter_kit/CONTEST.md` §6.

Detection tips, outcome states, and the full action surface are in the starter kit — not repeated here.
