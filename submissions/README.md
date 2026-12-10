# Submissions

Each team has **one folder here**: `submissions/<your-team>/` (the organizer tells you which name).

## The rules
1. **Only create/edit files inside _your own_ folder.** A PR that changes anything outside
   `submissions/<your-team>/` fails the `submissions-guard` check and won't be merged.
2. **Don't touch another team's folder** or the `starter_kit/`.
3. Your folder is **public** — don't commit secrets (API keys!). At eval time the organizer supplies
   the model key in a sandbox; you never commit one.

## What to submit
```
submissions/<your-team>/
  agent.py        # entrypoint — runnable as: python agent.py --api <url> --token <your-token>
  README.md       # one paragraph on your detection approach (optional but encouraged)
  ...             # any helper files your agent imports (keep them in your folder)
```
- **Entrypoint contract:** `python agent.py --api <RANGE_URL> --token <TOKEN>` starts your agent,
  which reads telemetry and issues containment actions until the run ends. Start from `_template/`.
- **Self-contained:** import only the standard library, the provided `starter_kit/client.py`, and
  files **inside your folder**.

## How to submit (fork → pull request)
One-time setup, then repeat steps 4–7 whenever you update your agent.

```bash
# 1. Fork this repo on GitHub, then clone YOUR fork:
git clone https://github.com/<your-username>/cyber-range-submissions.git
cd cyber-range-submissions

# 2. Point "upstream" at the intake repo so you can stay in sync:
git remote add upstream https://github.com/hackathon-tlv/cyber-range-submissions.git

# 3. Before each session, sync your fork:
git fetch upstream && git checkout main && git merge upstream/main

# 4. Branch for your submission:
git checkout -b submit-<your-team>

# 5. Add/edit files ONLY inside submissions/<your-team>/ (nothing else).

# 6. Commit and push to YOUR fork:
git add submissions/<your-team>/
git commit -m "<your-team>: update agent"
git push origin submit-<your-team>
```
7. On GitHub, open a **Pull Request** from `your-fork:submit-<your-team>` into
   `hackathon-tlv/cyber-range-submissions:main`. The `submissions-guard` check runs automatically
   and must pass (it confirms you only touched your own folder). The organizer reviews and merges.

**After merge:** the organizer's eval picks up your agent automatically. To update, sync (step 3),
push again — the same PR updates, or open a new one. Keep everything inside `submissions/<your-team>/`.
