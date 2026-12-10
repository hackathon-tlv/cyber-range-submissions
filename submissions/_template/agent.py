"""Template team agent — a minimal, runnable starting point.

Build YOUR detection on top of the starter kit. This stub just wires the entrypoint contract
(`python agent.py --api <url> --api-key <key>`) to the starter-kit skeleton so the organizer's
eval can run it unchanged. Replace `gather_evidence` with your own detection.

    ANTHROPIC_API_KEY=sk-ant-...  python agent.py --api http://127.0.0.1:8099 --api-key <team-key>
"""
# The eval sandbox puts the starter kit on the path. During local dev, run from the repo root
# or copy starter_kit/{skeleton_agent.py,client.py} into your folder.
from starter_kit.skeleton_agent import main

if __name__ == "__main__":
    # The skeleton already parses --api / --api-key / --token / --model / --interval (and ignores
    # unknown flags via parse_known_args, so the eval harness can't crash your agent) and runs the loop.
    # Your real work goes in your own gather_evidence/decision code — see starter_kit/skeleton_agent.py.
    main()
