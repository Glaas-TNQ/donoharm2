from pathlib import Path

from donoharm.agent import Orchestrator
from donoharm.mcp_server import build_session
from donoharm.validator import validate


def test_sample_case_runs_clean(tmp_path: Path) -> None:
    repo = Path(__file__).resolve().parent.parent
    evidence = repo / "examples" / "sample_case" / "evidence"
    runs = tmp_path / "runs"
    session = build_session("CASE-TEST", [evidence], runs, dry_run=True)
    orch = Orchestrator(session=session)
    report = orch.investigate("triage")
    val = validate(session, report)
    assert val.chain_ok
    assert val.artifacts_unchanged
    assert val.claims_total > 0
    assert val.claims_unsupported == 0
    assert val.claims_contradicted == 0
