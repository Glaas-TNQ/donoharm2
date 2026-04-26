"""End-to-end reproducibility script for CASE-EVIL-001.

This script runs without any API key, without SIFT installed, and
without network access. It exercises the full DoNoHarm pipeline against
the deterministic sample case and prints a single PASS/FAIL line you
can grep in CI.

Usage:
    python examples/run_investigation.py
    python examples/run_investigation.py --hash-check
    python examples/run_investigation.py --case CASE-EVIL-001 --evidence examples/sample_case/evidence
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from donoharm.agent import Orchestrator  # noqa: E402
from donoharm.audit import sha256_file  # noqa: E402
from donoharm.hallucination import ClaimValidator  # noqa: E402
from donoharm.mcp_server import build_session  # noqa: E402
from donoharm.validator import write_validation, validate  # noqa: E402

DEFAULT_CASE = "CASE-EVIL-001"
DEFAULT_EVIDENCE = ROOT / "examples" / "sample_case" / "evidence"


def hash_check(evidence_root: Path) -> int:
    """Print a sorted SHA-256 manifest of the sample evidence tree.

    The hashes are deterministic across machines, so a reviewer can
    compare them against the manifest in `examples/sample_case/MANIFEST.txt`.
    """
    manifest = []
    for p in sorted(evidence_root.rglob("*")):
        if p.is_file():
            manifest.append(f"{sha256_file(p)}  {p.relative_to(evidence_root)}")
    print("\n".join(manifest))
    return 0


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--case", default=DEFAULT_CASE)
    parser.add_argument("--evidence", type=Path, default=DEFAULT_EVIDENCE)
    parser.add_argument("--runs", type=Path, default=ROOT / "runs")
    parser.add_argument("--hash-check", action="store_true")
    args = parser.parse_args()

    if args.hash_check:
        return hash_check(args.evidence)

    session = build_session(args.case, [args.evidence], args.runs, dry_run=True)
    print(f"[+] case={args.case} artifacts={len(session.vault.list_registered())}")

    orch = Orchestrator(session=session)
    report = orch.investigate(
        "Triage host PC-04 for the suspected AI-driven intrusion. "
        "Identify initial access, execution chain, persistence, lateral movement, "
        "and credential access. Produce a tool-grounded, citation-backed report."
    )
    (session.runs_dir / "report.md").write_text(report, encoding="utf-8")

    val = validate(session, report)
    write_validation(session, report)

    cv = ClaimValidator(chain=session.chain, tool_outputs_dir=session.runs_dir / "outputs")
    verdicts = cv.validate_report(report)
    final = cv.filter_report(report, verdicts)
    (session.runs_dir / "report.final.md").write_text(final, encoding="utf-8")

    summary = {
        "case": args.case,
        "audit_chain_ok": val.chain_ok,
        "artifacts_unchanged": val.artifacts_unchanged,
        "claims_total": val.claims_total,
        "claims_grounded": val.claims_grounded,
        "claims_unsupported": val.claims_unsupported,
        "claims_contradicted": val.claims_contradicted,
        "audit_entries": len(session.chain.all()),
        "runs_dir": str(session.runs_dir),
    }
    print(json.dumps(summary, indent=2))

    ok = (val.chain_ok and val.artifacts_unchanged
          and val.claims_unsupported == 0 and val.claims_contradicted == 0
          and val.claims_total > 0)
    print("RESULT:", "PASS" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
