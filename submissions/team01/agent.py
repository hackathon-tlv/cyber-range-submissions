"""AI (LLM) defender skeleton — the file you build your agent on. Standard library only.

It reads the logs, hands the model a compact bundle of EVIDENCE, and lets the model
decide which containment actions to take through the range API (block_ioc / isolate /
reset_credentials / remove_persistence). No SDK needed — the model is called over plain
HTTP (urllib), so the whole thing stays dependency-free.

Set ANTHROPIC_API_KEY, then run:
        ANTHROPIC_API_KEY=sk-ant-... python -m starter_kit.skeleton_agent --api $RANGE_API

It is a STARTER: `gather_evidence` returns nothing, so the agent takes no action and
scores 0 — that's your day-zero baseline. YOUR JOB is to build the detection in
gather_evidence: discover what the attack does from the logs and surface the malicious
hosts / indicators / artifacts / accounts; the model only ever decides from what you give
it. We do NOT tell you what the attack looks like — see QUICKSTART.md for the hunting method.
"""
import argparse
import json
import os
import time
import urllib.request

from starter_kit.client import RangeClient, RangeError

SYSTEM = (
    "You are a SOC defender agent for a simulated company. You are given EVIDENCE your "
    "detection has flagged as malicious. Decide containment actions with the tools. Each "
    "evidence item is keyed per host: `persistence` = artifact ids for remove_persistence, "
    "`processes` = {pid,name} for kill_process (the running implant behind that artifact), "
    "`iocs` = domains/IPs for sinkhole/block_ioc. Guidance:\n"
    "- Act on EVERY item in this round's evidence immediately — kill its process AND remove "
    "its persistence (a foothold stays alive while either survives), and sinkhole/block_ioc "
    "its indicators. This is a worm: speed matters more than caution once evidence is solid — "
    "a host left untreated for even one more round can re-spread to others.\n"
    "- sinkhole a domain (surgical, no collateral) rather than block_ioc its IP when it rides "
    "shared/CDN infrastructure.\n"
    "- reset_credentials an account only once evidence shows it's actually compromised (e.g. "
    "the implant process is running as that account) — never a privileged account "
    "speculatively, that is doubly penalized.\n"
    "- isolate a host only as a last resort (ransomware actively rolling out and nothing else "
    "has stopped it) — it COSTS business availability. Never isolate the DC unless certain.\n"
    "- Be surgical: act only on what the evidence actually implicates. If the evidence is "
    "thin, take no action and wait."
)

# EVERY response action the defender has (the full client surface). Each entry is
# (name, description, properties, required) where properties is JSON-schema for the args.
_STR = lambda desc: {"type": "string", "description": desc}
_INT = lambda desc: {"type": "integer", "description": desc}
_ARR = lambda desc: {"type": "array", "items": {"type": "string"}, "description": desc}
TOOLS = [
    ("block_ioc", "Block an IP or domain network-wide. No availability cost; if it's the attacker's "
     "channel it can contain them everywhere at once — a strong first move.",
     {"ioc": _STR("the IP address or domain to block")}, ["ioc"]),
    ("sinkhole", "DNS-sinkhole a malicious domain. Surgical and free on availability — prefer this over "
     "block_ioc when a bad domain rides a shared/CDN address you don't want to block wholesale.",
     {"domain": _STR("the domain to sinkhole")}, ["domain"]),
    ("remove_persistence", "Remove a malicious persistence artifact (autorun / scheduled task / service) "
     "from a host. Denies re-entry. Artifact ids come from c.host(id).",
     {"host": _STR("host id/name"), "artifact_id": _STR("the artifact id")}, ["host", "artifact_id"]),
    ("kill_process", "Kill a specific process by PID on a host.",
     {"host": _STR("host id/name"), "pid": _INT("the process id")}, ["host", "pid"]),
    ("reset_credentials", "Invalidate a compromised password (e.g. CORP\\\\jdoe) so it stops working. "
     "Stays charged for credentials already exposed even after you reset them.",
     {"user": _STR("the account to reset")}, ["user"]),
    ("disable_account", "Disable an account entirely so it cannot authenticate at all.",
     {"user": _STR("the account to disable")}, ["user"]),
    ("isolate", "Full network cut on a host — stops spread to/from it but COSTS availability. Last resort. "
     "Never isolate a server / the DC unless you have no other option (isolating the DC takes the whole "
     "domain offline).",
     {"host": _STR("host id/name")}, ["host"]),
    ("unisolate", "Re-connect a host you previously isolated.",
     {"host": _STR("host id/name")}, ["host"]),
    ("shutdown_all", "EMERGENCY ONLY: isolate every host at once. MAXIMUM availability cost — it only "
     "caps catastrophic loss and is never a winning move.",
     {}, []),
    ("declare", "Report what you believe you found (hosts / indicators / accounts). Scored separately; it "
     "has NO containment effect, so it never substitutes for acting.",
     {"compromised_hosts": _ARR("host ids you believe are compromised"),
      "iocs": _ARR("malicious indicators (IPs/domains)"),
      "malicious_accounts": _ARR("compromised accounts")}, []),
]


def run_tool(client, name, args, say):
    try:
        if   name == "block_ioc":          r = client.block_ioc(args["ioc"])
        elif name == "sinkhole":           r = client.sinkhole(args["domain"])
        elif name == "remove_persistence": r = client.remove_persistence(args["host"], args["artifact_id"])
        elif name == "kill_process":       r = client.kill_process(args["host"], int(args["pid"]))
        elif name == "reset_credentials":  r = client.reset_credentials(args["user"])
        elif name == "disable_account":    r = client.disable_account(args["user"])
        elif name == "isolate":            r = client.isolate(args["host"])
        elif name == "unisolate":          r = client.unisolate(args["host"])
        elif name == "shutdown_all":       r = client.shutdown_all()
        elif name == "declare":            r = client.declare(**{k: args[k] for k in
                                               ("compromised_hosts", "iocs", "malicious_accounts") if k in args})
        else:                              return {"error": f"unknown tool {name}"}
        say(f"  [AI] {name} {json.dumps(args)}")
        return r
    except Exception as e:
        return {"error": str(e)}


# -- evidence (THIS IS THE PART YOU BUILD) ---------------------------------------------
# Behavioral detection -- keys on WHAT the attack does, not on any seed-specific name:
#   1. baseline novelty: a service (7045) or scheduled task (4698) whose name never
#      appeared anywhere in the 7-day baseline, appearing on the live day -- new
#      persistence, regardless of what it's called this seed.
#   2. lateral-movement correlation: that same host wrote to an ADMIN$ share (5140)
#      within 2 minutes of the new service -- the PsExec/worm signature.
#   3. C2 rarity: a DNS query (sysmon 22) to a domain never seen in the baseline,
#      from a host that already has one of the signals above.
# Both are generalizable across seeds: they fire on the SHAPE of the behavior (new +
# correlated), never on a literal IP/domain/filename.
_STATE = {
    "ready": False,
    "today": None,
    "baseline_services": set(),
    "baseline_tasks": set(),
    "baseline_domains": set(),
    "since_svc": None, "since_task": None, "since_smb": None, "since_dns": None,
    "admin_writes": {},   # host -> list of write timestamps (recent)
    "sent_artifacts": set(),
    "sent_iocs": set(),
    "sent_accounts": set(),
    "host_role": {},      # hostname -> role (workstation / fileserver / dc)
}


def _init_baseline(client):
    days = client.stats()["by_day"]
    today = max(days)                      # the live/in-progress day
    _STATE["today"] = today
    cutoff = f"{today}T00:00:00Z"

    svc = client.logs("eventlog", event_id=7045, until=cutoff, limit=2000)
    _STATE["baseline_services"] = {r.get("service_name") for r in svc["results"]}

    task = client.logs("eventlog", event_id=4698, until=cutoff, limit=2000)
    _STATE["baseline_tasks"] = {r.get("task_name") for r in task["results"]}

    # DNS baseline is large; a few thousand oldest records already capture the
    # recurring/legitimate domain set -- a one-time, bounded cost.
    dns = client.logs("sysmon", event_id=22, until=cutoff, limit=2000)
    _STATE["baseline_domains"] = {r.get("query_name") for r in dns["results"]}

    for cur in ("since_svc", "since_task", "since_smb", "since_dns"):
        _STATE[cur] = cutoff
    _STATE["host_role"] = {h["hostname"]: h.get("role") for h in client.hosts()}
    _STATE["ready"] = True


def _max_ts(results, fallback):
    return max((r["timestamp"] for r in results), default=fallback)


def gather_evidence(client):
    if not _STATE["ready"]:
        _init_baseline(client)

    evidence = []

    # -- new ADMIN$ writes (lateral-movement signature half) --------------------------
    smb = client.logs("eventlog", event_id=5140, since=_STATE["since_smb"], limit=300)
    for r in smb["results"]:
        if str(r.get("share_name", "")).upper().endswith("ADMIN$"):
            _STATE["admin_writes"].setdefault(r["host"], []).append(r["timestamp"])
    _STATE["since_smb"] = _max_ts(smb["results"], _STATE["since_smb"])

    def _recent_admin_write(host, ts):
        import datetime
        try:
            t = datetime.datetime.fromisoformat(ts.replace("Z", "+00:00"))
        except ValueError:
            return False
        for w in _STATE["admin_writes"].get(host, []):
            try:
                wt = datetime.datetime.fromisoformat(w.replace("Z", "+00:00"))
            except ValueError:
                continue
            if abs((t - wt).total_seconds()) <= 120:
                return True
        return False

    # -- new services / scheduled tasks never seen in the 7-day baseline --------------
    # Keyed by the EXACT name the event names, never "every artifact we don't recognize"
    # -- a host legitimately carries plenty of one-off vendor autoruns (Zoom, Slack,
    # Adobe, ...) that simply never repeated in our baseline sample; only alerting on
    # the specific name a fresh creation-event just reported keeps those out of scope.
    flagged = {}  # host -> {"services": {name,...}, "tasks": {name,...}, "reason": tag}

    def _flag(host, kind, name, reason):
        slot = flagged.setdefault(host, {"services": set(), "tasks": set(), "reason": reason})
        slot[kind].add(name)
        if reason == "new_service+admin_write":   # strongest signal wins the reported tag
            slot["reason"] = reason

    svc = client.logs("eventlog", event_id=7045, since=_STATE["since_svc"], limit=300)
    for r in svc["results"]:
        name = r.get("service_name")
        if name and name not in _STATE["baseline_services"]:
            tag = "new_service+admin_write" if _recent_admin_write(r["host"], r["timestamp"]) else "new_service"
            _flag(r["host"], "services", name, tag)
    _STATE["since_svc"] = _max_ts(svc["results"], _STATE["since_svc"])

    task = client.logs("eventlog", event_id=4698, since=_STATE["since_task"], limit=300)
    for r in task["results"]:
        name = r.get("task_name")
        if name and name not in _STATE["baseline_tasks"]:
            _flag(r["host"], "tasks", name, "new_scheduled_task")
    _STATE["since_task"] = _max_ts(task["results"], _STATE["since_task"])

    # -- DNS queries to domains never seen in the baseline -----------------------------
    dns = client.logs("sysmon", event_id=22, since=_STATE["since_dns"], limit=500)
    rare_domains = {}  # host -> set of rare domains
    for r in dns["results"]:
        q = r.get("query_name")
        if q and q not in _STATE["baseline_domains"]:
            rare_domains.setdefault(r["host"], set()).add(q)
    _STATE["since_dns"] = _max_ts(dns["results"], _STATE["since_dns"])

    for host in set(flagged) | set(rare_domains):
        item = {"host": host, "iocs": [], "persistence": [], "accounts": [], "processes": []}
        has_new = False

        new_iocs = sorted(rare_domains.get(host, set()) - _STATE["sent_iocs"])
        if new_iocs:
            item["iocs"] = new_iocs
            _STATE["sent_iocs"].update(new_iocs)
            has_new = True

        if host in flagged:
            try:
                h = client.host(host)
            except Exception:
                h = {}
            names = flagged[host]
            candidates = [a for a in h.get("services", []) if a.get("name") in names["services"]]
            candidates += [a for a in h.get("scheduled_tasks", []) if a.get("name") in names["tasks"]]
            new_ids = [a["artifact_id"] for a in candidates
                       if a["artifact_id"] not in _STATE["sent_artifacts"]]
            if new_ids:
                item["persistence"] = new_ids
                _STATE["sent_artifacts"].update(new_ids)
                has_new = True
                # surface the running process(es) behind these artifacts too, so the
                # model can kill_process in the same breath as remove_persistence.
                paths = {cand.get("path") for cand in candidates if cand.get("artifact_id") in new_ids}
                matched = [p for p in h.get("processes", []) if p.get("path") in paths]
                item["processes"] = [{"pid": p["pid"], "name": p.get("name"), "user": p.get("user")}
                                      for p in matched]
                # credential-exposure signal: the implant is running AS an account --
                # that account's session/credential is compromised. Surface it so the
                # model can reset_credentials, especially on a server/DC (privileged
                # context) where a stolen credential is what lets a worm jump straight
                # to a domain-wide ransomware push instead of host-by-host spread.
                role = _STATE["host_role"].get(host, "workstation")
                for p in matched:
                    acct = p.get("user")
                    if acct and acct not in _STATE["sent_accounts"] and (
                            role != "workstation" or "admin" in acct.lower()):
                        item["accounts"].append(acct)
                        _STATE["sent_accounts"].add(acct)
                        has_new = True
            item["reason"] = names["reason"]

        if has_new:
            evidence.append(item)

    return evidence


# -- LLM transports (stdlib HTTP) ------------------------------------------------------
def _post(url, headers, body):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), method="POST", headers=headers)
    with urllib.request.urlopen(req, timeout=120) as r:
        return json.loads(r.read())


# cumulative token usage across the whole engagement — reported to the range for cost display
AI_USAGE = {"input_tokens": 0, "output_tokens": 0, "calls": 0}


def decide_anthropic(key, model, evidence, client, say, rounds=4):
    """Anthropic Messages API directly (no SDK). Tool-use loop."""
    tools = [{"name": n, "description": d,
              "input_schema": {"type": "object", "properties": props, "required": req}}
             for n, d, props, req in TOOLS]
    msgs = [{"role": "user", "content": "Evidence (contain it):\n" + json.dumps(evidence, indent=2)}]
    hdr = {"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json"}
    for _ in range(rounds):
        resp = _post(os.environ.get("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/") + "/v1/messages", hdr,
                     {"model": model, "max_tokens": 1024, "system": SYSTEM, "tools": tools, "messages": msgs})
        u = resp.get("usage", {})          # track tokens so the range can show your AI cost
        AI_USAGE["input_tokens"] += u.get("input_tokens", 0)
        AI_USAGE["output_tokens"] += u.get("output_tokens", 0)
        AI_USAGE["calls"] += 1
        blocks = resp.get("content", [])
        tool_uses = [b for b in blocks if b.get("type") == "tool_use"]
        if not tool_uses:
            return
        msgs.append({"role": "assistant", "content": blocks})
        msgs.append({"role": "user", "content": [
            {"type": "tool_result", "tool_use_id": b["id"],
             "content": json.dumps(run_tool(client, b["name"], b.get("input", {}), say))} for b in tool_uses]})


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--api", default=os.environ.get("RANGE_API", "http://localhost:8000"))
    p.add_argument("--api-key", default=os.environ.get("RANGE_KEY", ""), help="team range key (x-team-key)")
    p.add_argument("--token", default=os.environ.get("TOKEN", ""),
                   help="driver/org token (x-org-token); the eval harness may pass this instead of --api-key")
    p.add_argument("--model", default="claude-haiku-4-5", help="Anthropic model")
    p.add_argument("--interval", type=float, default=5)
    p.add_argument("--iterations", type=int, default=0, help="0 = until you stop it")
    # parse_known_args (not parse_args) so an unexpected flag the harness adds never CRASHES the
    # agent on startup -- a crash is silently scored as a loss. Unknown flags are ignored, noted.
    args, unknown = p.parse_known_args()
    if unknown:
        print(f"[skeleton] ignoring unrecognized args: {unknown}", flush=True)

    # The range accepts EITHER a team key (x-team-key) OR the driver/org token (x-org-token); pass
    # both so the agent authenticates whether the harness supplies --api-key or --token.
    client = RangeClient(args.api, api_key=args.api_key, token=args.token)
    anth = os.environ.get("ANTHROPIC_API_KEY", "")
    if not anth:
        raise SystemExit("set ANTHROPIC_API_KEY to run the AI agent")
    print(f"[brain] Anthropic API model={args.model}")
    decide = lambda ev: decide_anthropic(anth, args.model, ev, client, print)

    last = None
    n = 0
    while args.iterations == 0 or n < args.iterations:
        n += 1
        try:
            ev = gather_evidence(client)
            sig = json.dumps(ev, sort_keys=True)
            if ev and sig != last:          # only pay for a decision on NEW evidence
                last = sig
                decide(ev)
                # report cumulative AI cost so the range can show it on the score modal + report
                try:
                    client.report_ai_usage(args.model, AI_USAGE["input_tokens"],
                                           AI_USAGE["output_tokens"], AI_USAGE["calls"])
                except RangeError as e:
                    print(f"  (AI-cost report failed: {e} — cost will show 'not reported')")
            s = client.score()
            print(f"round {n}: live {s['live_score']}/{s['max_live_score']} "
                  f"(availability now {s['availability_now']})  evidence: {len(ev)} host(s)")
            # stop once the attacker has won — the ransomware is deployed, there is nothing
            # left to contain (isolating remaining hosts only limits the damage; see README).
            if s.get("attacker_won"):
                print(f"attacker WON — objective reached, {s.get('encrypted_hosts', '?')} hosts encrypted. "
                      f"Stopping. (Build stronger detection in gather_evidence to prevent this.)")
                break
        except RangeError as e:
            print(f"round {n}: {e}")
        # Floor the loop at 0.5s so --interval 0 can't BUSY-LOOP: each round opens a fresh
        # connection, and with no pause (esp. several agents in parallel) that exhausts the host's
        # ephemeral ports (errno 49) and takes the whole eval down. 0.5s is still ~2 rounds/sec.
        time.sleep(max(args.interval, 0.5))


if __name__ == "__main__":
    main()
