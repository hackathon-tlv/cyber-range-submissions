# team01

Defender agent for the AI-vs-AI cyber range.

- Entrypoint: `agent.py`, runnable as `python agent.py --api <url> --api-key <team-key>`.
- Reads telemetry and acts only through the range API (`starter_kit/client.py`).
- Detection lives in `gather_evidence`.
