from pathlib import Path

from donoharm.audit import AuditChain
from donoharm.hallucination import ClaimValidator, Verdict


def test_unsupported_claim_flagged(tmp_path: Path) -> None:
    chain = AuditChain(log_path=tmp_path / "audit.jsonl")
    chain.append("volatility", {"argv": ["-q", "pslist"]}, {}, {})
    cv = ClaimValidator(chain=chain)
    report = "## Findings\n- The attacker exfiltrated 4GB of data."
    verdicts = cv.validate_report(report)
    assert verdicts and verdicts[0].verdict == Verdict.UNSUPPORTED


def test_grounded_claim_passes(tmp_path: Path) -> None:
    chain = AuditChain(log_path=tmp_path / "audit.jsonl")
    e = chain.append("volatility", {"argv": ["-q", "pslist"]}, {}, {})
    cv = ClaimValidator(chain=chain)
    report = f"## Findings\n- powershell.exe -enc observed [{e.evidence_id}]"
    verdicts = cv.validate_report(report)
    assert verdicts[0].verdict == Verdict.GROUNDED


def test_hyp_lines_skipped(tmp_path: Path) -> None:
    chain = AuditChain(log_path=tmp_path / "audit.jsonl")
    cv = ClaimValidator(chain=chain)
    verdicts = cv.validate_report("## Findings\n- [HYP] possible C2 at 1.2.3.4")
    assert verdicts == []
