# Deployment

DoNoHarm has three deployment surfaces, in increasing order of fidelity.

## 1. Local Python (judging machines, CI, demo)

```bash
git clone https://github.com/<owner>/donoharm
cd donoharm
python -m pip install -r requirements.txt
PYTHONPATH=src python examples/run_investigation.py
```

- Runs in <5 seconds, no network, no SIFT, no API key.
- All findings come from deterministic simulators; every audit entry is annotated `notes="SIMULATED"`.

## 2. Slim Docker image (offline reproducibility)

```bash
docker build --target donoharm -t donoharm:latest .
docker compose run donoharm
```

The compose file enforces `network_mode: none`, `read_only: true`, and binds the evidence
directory `:ro`. The default command runs the same case as section 1.

## 3. SIFT-based Docker image (full fidelity)

```bash
# Pre-req: have a SANS SIFT base image available (see SANS distribution).
# We pin to digitalsleuth/sift-remnux:sift-latest by default — adjust to your build.
docker build --target donoharm-sift -t donoharm:sift .
docker compose --profile sift run donoharm-sift
```

This image includes the real Volatility 3, Plaso, Sleuthkit, YARA, exiftool, etc., wired up
through the same `ToolRunner` chokepoint. Audit entries for these calls do **not** carry the
`SIMULATED` note, so judges can immediately differentiate real and simulated findings.

## 4. Standalone MCP Server (drive from any MCP client)

```bash
PYTHONPATH=src donoharm-mcp \
    --case CASE-001 \
    --evidence /cases/001/evidence \
    --runs /var/lib/donoharm/runs
```

The server speaks MCP over stdio. Wire it into:

- **Claude Code** — add to `mcpServers` in your project settings.
- **Cursor / Cline / Aider** — same, per their MCP client docs.
- **LangGraph / CrewAI / AutoGen** — call `donoharm.mcp_server.dispatch()` directly from a
  graph node (skipping the JSON-RPC framing entirely).

## Environment variables

| Variable | Effect |
|---|---|
| `ANTHROPIC_API_KEY` | If set, `Orchestrator` uses Claude; otherwise the deterministic playbook runs. |
| `DONOHARM_TIMEOUT_SECONDS` | Per-tool subprocess timeout (default 600). |

## Hardening checklist (for a real deployment)

- Mount evidence read-only (`-v /cases/001/evidence:/cases/001/evidence:ro`).
- Run with `--cap-drop=ALL --cap-add=SYS_ADMIN` (the latter only required if you want
  `chattr +i` to succeed).
- `--network=none` unless you explicitly need to download YARA rules at run time.
- Pin `donoharm:sift` digest in production; never `:latest`.
- Send `audit.jsonl` to an append-only log sink (e.g. an S3 bucket with object lock) on every
  run, so the chain survives container teardown.
- Run `donoharm verify --case <id>` from a separate process / different host before trusting
  any report.
