# Sample case — `CASE-EVIL-001`

Synthetic IR scenario for reproducibility. Inspired by a typical
"AI-attacker → 8-minute domain compromise" intrusion pattern referenced
by the FIND EVIL hackathon.

## Scenario

> 2026-04-26 09:14 UTC — A SOC analyst at ACME Corp receives an EDR
> alert: encoded PowerShell spawned from `winword.exe` on `PC-04`,
> followed by an outbound connection to `evil.example.net`. Memory and
> disk images of `PC-04` were captured 11 minutes after the alert.
> Attacker behaviour suggests automated tooling (CVE chaining,
> credential dumping, lateral movement attempts toward DC-01). Goal:
> autonomously triage the host and produce a findings report with full
> forensic traceability.

## Artifacts

The hackathon repo ships only **synthetic, hash-stable text artifacts**
that drive the deterministic simulators in `donoharm.simulators`. Real
memory dumps and E01 images are referenced in `dataset.md` so judges
running on a SIFT host can replace the fixtures with real captures.

```
evidence/
├── memory.dmp                 # placeholder; replace with real .dmp on SIFT
├── disk.E01                   # placeholder; replace with real .E01 on SIFT
└── sim/                       # deterministic fixtures used in dry-run mode
    ├── volatility-pslist.txt
    ├── volatility-pstree.txt
    ├── volatility-netscan.txt
    ├── volatility-malfind.txt
    ├── volatility-cmdline.txt
    ├── psort-timeline.csv
    └── yara-matches.txt
```

## Reproducibility

```bash
# 1. Hash check the fixtures
python examples/run_investigation.py --hash-check

# 2. Run the full investigation in dry-run mode (no SIFT required)
python examples/run_investigation.py

# 3. Verify the audit chain
donoharm verify --case CASE-EVIL-001
```

Expected outputs (all under `runs/CASE-EVIL-001/`):

| File | Description |
| --- | --- |
| `audit.jsonl` | Hash-chained tool audit log (forensic timeline) |
| `outputs/E*.stdout` | Raw stdout of every tool invocation |
| `report.md` | Orchestrator's raw report |
| `report.final.md` | Hallucination-filtered report |
| `validation.json` | Per-claim verdicts from `ClaimValidator` |
| `orchestrator.jsonl` | Step-by-step agent trace |
