# DoNoHarm 🩺

> Autonomous incident-response agent for the **SANS SIFT Workstation** — designed for the
> [FIND EVIL hackathon](https://findevil.devpost.com).
>
> Adversaries reach domain admin in **under 8 minutes**. Defenders need agents that match that
> velocity *without* compromising forensic integrity. DoNoHarm is built around a single rule
> borrowed from medicine: **first, do no harm to the evidence.**

[![tests](https://img.shields.io/badge/tests-10%20passing-brightgreen)](#try-it-out)
[![license](https://img.shields.io/badge/license-MIT-blue)](LICENSE)
[![python](https://img.shields.io/badge/python-3.10%2B-blue)](pyproject.toml)
[![architecture](https://img.shields.io/badge/architecture-Custom%20MCP%20Server-purple)](ARCHITECTURE.md)

---

## TL;DR

- **What it is:** a Custom MCP Server wrapping ~12 SIFT DFIR tools (Volatility, Plaso, Sleuthkit,
  YARA, ...) behind architectural guardrails plus an orchestrator/validator agent pair driven by
  Claude.
- **What makes it different:** every claim the agent emits **must cite an audit-chain entry**.
  Hallucinations are filtered out architecturally, not by prompt-engineering. Evidence is opened
  read-only, hashed before/after every tool, and the audit log is a SHA-256 hash chain.
- **How to try it (offline, ~5 seconds, no SIFT, no API key required):**
  ```bash
  python -m pip install -r requirements.txt
  PYTHONPATH=src python examples/run_investigation.py
  # → RESULT: PASS  (32 grounded claims, 0 unsupported, 0 contradicted)
  ```

---

## Why "DoNoHarm"

The classical Hippocratic principle. In digital forensics, the equivalent is *evidence
preservation*: you can analyse, but you cannot alter. An autonomous agent that touches evidence
without that constraint is worse than no agent at all — it produces conclusions that *cannot be
defended in court or in an after-action review*.

DoNoHarm enforces evidence integrity in the **architecture**, not the system prompt:

| Threat | DoNoHarm mitigation | Where it lives |
|---|---|---|
| Agent edits evidence file in place | Vault locks file read-only (`chmod -w`, `chattr +i`) and operates on tmpfs scratch copies | `guardrails.EvidenceVault` |
| Agent reaches outside evidence root via `..` or symlink | Path resolution + `relative_to()` containment check | `guardrails.EvidenceVault._resolve_inside` |
| Agent runs arbitrary shell | Tool allow-list + argv shape validation | `guardrails.ALLOWED_BINARIES` |
| Audit log is tampered to hide a step | SHA-256 hash chain replayed on every read | `audit.AuditChain.verify` |
| Agent fabricates findings ("hallucination") | Every report claim must cite an `evidence_id`; uncited claims dropped | `hallucination.ClaimValidator` |
| Tool produces non-deterministic output that drifts a re-run | Validator re-runs a sample plugin and byte-compares stdout | `validator.validate` |
| Network exfiltration via tool plugin | `network_mode: none` + `unshare -n` in compose | `docker-compose.yml` |

---

## Architecture at a glance

```
              ┌─────────────────────────────────────────┐
              │  Orchestrator (Claude, plan→act→reflect)│
              │   - never sees raw filesystem           │
              │   - emits cited claims only             │
              └────────────────┬────────────────────────┘
                               │ MCP (JSON-RPC over stdio)
              ┌────────────────▼────────────────────────┐
              │  DoNoHarm Custom MCP Server              │
              │   - argv allow-list                      │
              │   - input/output hashing                 │
              │   - hash-chained audit JSONL             │
              └────────────────┬────────────────────────┘
                               │
        ┌──────────────────────┼─────────────────────────┐
        │                      │                         │
   EvidenceVault          ToolRunner               ClaimValidator
   (read-only,            (subprocess,             (re-checks every
    chattr+i,              timeout, captured        claim against the
    scratch copies)         stdout/stderr)           audit chain)
        │                      │                         │
        ▼                      ▼                         ▼
  /cases/.../evidence   vol.py · log2timeline ·   runs/.../validation.json
  (mounted :ro)         fls · yara · strings ·
                        psort · exiftool · ...
```

Full diagram + sequence walk-through: [ARCHITECTURE.md](ARCHITECTURE.md).

---

## Try it out

### Zero-dependency demo (recommended for judges)

```bash
git clone https://github.com/<owner>/donoharm
cd donoharm
python -m pip install -r requirements.txt
PYTHONPATH=src python examples/run_investigation.py
```

Expected output:

```
[+] case=CASE-EVIL-001 artifacts=9
{
  "case": "CASE-EVIL-001",
  "audit_chain_ok": true,
  "artifacts_unchanged": true,
  "claims_total": 32,
  "claims_grounded": 32,
  "claims_unsupported": 0,
  "claims_contradicted": 0,
  "audit_entries": 19,
  "runs_dir": "runs/CASE-EVIL-001"
}
RESULT: PASS
```

Open `runs/CASE-EVIL-001/report.final.md`, `audit.jsonl`, and `validation.json` to inspect the
agent's full trail.

### With a real Anthropic key (LLM-driven path)

```bash
export ANTHROPIC_API_KEY=sk-ant-...
PYTHONPATH=src python -m donoharm.cli investigate \
    --case CASE-EVIL-001 \
    --evidence examples/sample_case/evidence \
    --prompt "Triage host PC-04 for the suspected intrusion"
```

The orchestrator will plan, call MCP tools, self-correct on failures, and produce a citation-only
report. Without a key the same code path runs deterministically through the offline playbook
planner.

### On a real SIFT Workstation

```bash
docker build --target donoharm-sift -t donoharm:sift .
docker compose --profile sift run donoharm-sift \
    investigate --case CASE-001 \
    --evidence /cases/001/evidence --no-dry-run
```

`ToolRunner` auto-detects when `vol.py`, `fls`, `yara`, etc. are on `PATH` and bypasses the
deterministic simulators. The audit log shows `notes != "SIMULATED"` for those entries — judges
can tell at a glance which findings came from real vs. simulated tools.

---

## Repository layout

```
donoharm/
├── src/donoharm/
│   ├── audit.py            # SHA-256 hash-chained JSONL log
│   ├── guardrails.py       # EvidenceVault + tool allow-list
│   ├── hallucination.py    # ClaimValidator (citation grounding)
│   ├── runner.py           # The single chokepoint where binaries run
│   ├── simulators.py       # Deterministic offline tool fakes
│   ├── tools/dfir.py       # SIFT tool wrappers
│   ├── mcp_server.py       # Custom MCP Server (stdio)
│   ├── agent.py            # Orchestrator (Claude or playbook)
│   ├── validator.py        # Independent second-opinion pass
│   └── cli.py              # `donoharm investigate / verify / report`
├── tests/                  # 10 tests, run in <2s
├── examples/
│   ├── run_investigation.py
│   └── sample_case/        # synthetic CASE-EVIL-001 (text-only, hash-stable)
├── ARCHITECTURE.md
├── ACCURACY.md             # accuracy report (FP / missed-artifact / integrity)
├── DEPLOYMENT.md
├── Dockerfile              # slim image + opt-in SIFT image
└── docker-compose.yml      # network_mode: none, read_only: true
```

---

## Hackathon submission checklist

| Required | Where |
|---|---|
| Public GitHub repo (MIT/Apache) | this repo, [LICENSE](LICENSE) |
| Demo video ≤5 min | `docs/DEMO_SCRIPT.md` (record once judging opens) |
| Architecture diagram | [ARCHITECTURE.md](ARCHITECTURE.md) |
| Project description | this README |
| Dataset documentation | [examples/sample_case/dataset.md](examples/sample_case/dataset.md) |
| Accuracy report | [ACCURACY.md](ACCURACY.md) |
| Try-it-out instructions | this README + [DEPLOYMENT.md](DEPLOYMENT.md) |
| Structured execution logs | `runs/<case>/audit.jsonl` + `orchestrator.jsonl` |

---

## Why we expect this to win on the FIND EVIL rubric

1. **Autonomous Execution Quality (tiebreaker).** Plan→act→reflect→cite loop with explicit
   2-strike failure handling and a hypothesis-degrade path (`[HYP]` lines). No infinite loops.
2. **IR Accuracy.** Hallucinations are filtered architecturally: `ClaimValidator` rejects every
   line not backed by a real audit entry. Re-execution check catches non-determinism.
3. **Breadth/Depth.** 12 SIFT tools wired in, full plan→timeline coverage, drop-in support for
   real evidence on SIFT — depth over shallow coverage.
4. **Constraint Implementation.** *Architectural* guardrails: read-only evidence, allow-listed
   tools, contained paths, no network. Defeating any of these requires modifying the source.
5. **Audit Trail Quality.** Every finding ↔ `evidence_id` ↔ tool invocation ↔ argv ↔ stdout
   SHA-256. Tamper-evident hash chain. Reproducible byte-identical re-runs.
6. **Usability & Documentation.** One command to try; one Docker image to deploy on SIFT;
   ten tests pass in under two seconds.

---

## License

MIT — see [LICENSE](LICENSE).
