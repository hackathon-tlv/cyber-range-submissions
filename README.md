# Cyber Range — Submissions

**This is the public submission intake for the AI-vs-AI Cyber Range.** Fork it, build your defender
agent in `submissions/<your-team>/`, and open a pull request. You do **not** need access to the
private contest repo — everything you need to build, test, and submit is here.

```
starter_kit/                 # the client + skeleton you build on (read starter_kit/QUICKSTART.md first)
submissions/_template/       # copy this to submissions/<your-team>/
submissions/skeleton_team/   # worked example: the skeleton, unmodified (your day-zero baseline)
submissions/observer_team/   # worked example: observe-only (shows AI cost with no actions)
```

## Build in 3 steps
1. **Fork** this repo and clone your fork.
2. Read **[starter_kit/QUICKSTART.md](starter_kit/QUICKSTART.md)**, then copy `submissions/_template/`
   to `submissions/<your-team>/` and build your detection in `gather_evidence`.
3. Test against your range (the organizer gives you a URL + token), then **open a PR** — see
   [submissions/README.md](submissions/README.md) for the exact flow.

Merged submissions are picked up by the organizer's eval automatically. The contest engine, scoring,
and attacker live in a private repo — you never need it.
