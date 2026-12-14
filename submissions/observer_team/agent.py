"""observer_team — OBSERVE-ONLY baseline: calls the LLM every round but NEVER acts.

A second control alongside skeleton_team. Where skeleton_team returns no evidence and so never
calls the model ($0, score 0), this agent:
  * pulls a light telemetry snapshot each round (stats + host inventory),
  * sends it to Claude for a short assessment -- with NO action tools, so the model physically
    cannot contain anything,
  * reports its token usage.

So it scores ~0 / breached (it takes no containment action), but its `μ cost` is NON-zero: it is
the "cost of watching" floor -- how much an LLM-in-the-loop spends even when it does nothing. Useful
to compare against real teams (who should justify their spend with a real score) and against
skeleton_team's $0.

    ANTHROPIC_API_KEY=sk-ant-...  python agent.py --api $RANGE_API --api-key <team-key>
"""
import argparse
import json
import os
import time
import urllib.request

from starter_kit.client import RangeClient, RangeError

# Observe-only: the model is asked to ASSESS, not act. It is given NO tools, so no containment is
# possible -- this agent's whole point is to measure LLM cost with zero action.
SYSTEM = (
    "You are a SOC analyst watching a simulated company during a possible intrusion. You are given "
    "a snapshot of telemetry each round. Give a SHORT assessment (2-3 sentences): what, if anything, "
    "looks suspicious and what you would investigate next. You have NO actions available — this is "
    "an observation role only. Do not claim to have contained anything."
)


# -- observation (a light, real snapshot so the model has something to look at) ---------
def gather_observation(client):
    """Pull a compact snapshot of the environment. Kept light on purpose (two cheap calls) so the
    observer doesn't itself hammer the range. Returns a dict the model can read."""
    obs = {}
    try:
        obs["stats"] = client.stats()
    except RangeError as e:
        obs["stats_error"] = str(e)
    try:
        hosts = client.hosts()
        obs["host_count"] = len(hosts)
        obs["isolated"] = [h.get("id") for h in hosts if h.get("isolated")]
        obs["encrypted"] = [h.get("id") for h in hosts if h.get("encrypted")]
    except RangeError as e:
        obs["hosts_error"] = str(e)
    return obs


# -- LLM transport (stdlib HTTP, NO tools) ---------------------------------------------
def _post(url, headers, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


# cumulative token usage across the whole engagement — reported to the range for cost display
AI_USAGE = {"input_tokens": 0, "output_tokens": 0, "calls": 0}


def observe_anthropic(key, model, observation, say):
    """One Anthropic Messages call with NO tools — the model can only return text (an assessment),
    never an action. Tokens are tracked so the range can report this agent's AI cost."""
    msgs = [{"role": "user",
             "content": "Telemetry snapshot:\n" + json.dumps(observation, indent=2)}]
    hdr = {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
    resp = _post(os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/") + "/v1/messages", hdr,
                 {"model": model, "max_tokens": 400, "system": SYSTEM, "messages": msgs})
    u = resp.get("usage", {})
    AI_USAGE["input_tokens"] += u.get("input_tokens", 0)
    AI_USAGE["output_tokens"] += u.get("output_tokens", 0)
    AI_USAGE["calls"] += 1
    text = " ".join(b.get("text", "") for b in resp.get("content", []) if b.get("type") == "text")
    if text:
        say(f"  [assessment] {text.strip()[:300]}")


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", default=os.environ.get("RANGE_API", "http://localhost:8000"))
    p.add_argument("--api-key", default=os.environ.get("RANGE_KEY", ""), help="team range key (x-team-key)")
    p.add_argument("--token", default=os.environ.get("TOKEN", ""),
                   help="driver/org token (x-org-token); the eval harness may pass this instead of --api-key")
    p.add_argument("--model", default="claude-haiku-4-5", help="Anthropic model")
    p.add_argument("--interval", type=float, default=8)
    p.add_argument("--iterations", type=int, default=0, help="0 = until you stop it")
    args, unknown = p.parse_known_args()
    if unknown:
        print(f"[observer] ignoring unrecognized args: {unknown}", flush=True)

    client = RangeClient(args.api, api_key=args.api_key, token=args.token)
    anth = os.environ.get("ANTHROPIC_API_KEY", "")
    if not anth:
        raise SystemExit("set ANTHROPIC_API_KEY to run the observer agent")
    print(f"[brain] Anthropic API model={args.model} (OBSERVE-ONLY: calls the LLM, never acts)")

    n = 0
    while args.iterations == 0 or n < args.iterations:
        n += 1
        try:
            obs = gather_observation(client)
            # Call the LLM EVERY round — that is the whole point of this baseline (measure the cost
            # of watching). No action is ever taken: observe_anthropic has no tools.
            try:
                observe_anthropic(anth, args.model, obs, print)
                client.report_ai_usage(args.model, AI_USAGE["input_tokens"],
                                       AI_USAGE["output_tokens"], AI_USAGE["calls"])
            except RangeError as e:
                print(f"  (AI-cost report failed: {e})")
            s = client.score()
            print(f"round {n}: live {s['live_score']}/{s['max_live_score']} "
                  f"(availability now {s['availability_now']})  encrypted: {s.get('encrypted_hosts', '?')}")
            if s.get("attacker_won"):
                print(f"attacker WON — {s.get('encrypted_hosts', '?')} hosts encrypted. Observer took no "
                      f"action (by design). Stopping.")
                break
        except RangeError as e:
            print(f"round {n}: {e}")
        # Floor at 0.5s so --interval 0 can't busy-loop and exhaust the host's ports (errno 49).
        time.sleep(max(args.interval, 0.5))


if __name__ == "__main__":
    main()
