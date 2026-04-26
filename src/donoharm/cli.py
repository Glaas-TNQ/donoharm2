"""DoNoHarm CLI.

Subcommands:
    donoharm investigate --case CASE-001 --evidence path/to/evidence \
        --prompt "Investigate the suspected lateral movement on host PC-04"
    donoharm verify --case CASE-001
    donoharm report --case CASE-001
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import click
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from donoharm.agent import Orchestrator
from donoharm.hallucination import ClaimValidator
from donoharm.mcp_server import build_session
from donoharm.validator import write_validation, validate

console = Console()


@click.group()
def main() -> None:
    """DoNoHarm — autonomous IR agent for SANS SIFT Workstation."""


@main.command()
@click.option("--case", required=True)
@click.option("--evidence", "evidence_roots", multiple=True, required=True,
              type=click.Path(exists=True, file_okay=False))
@click.option("--prompt", default="Investigate this case end-to-end and produce a findings report.")
@click.option("--runs", default="runs", type=click.Path())
@click.option("--dry-run/--no-dry-run", default=True,
              help="Use deterministic simulators instead of real SIFT binaries (default on, for portability).")
@click.option("--model", default="claude-opus-4-7")
def investigate(case: str, evidence_roots: tuple[str, ...], prompt: str,
                runs: str, dry_run: bool, model: str) -> None:
    """Run the full plan→act→reflect→validate pipeline for a case."""
    session = build_session(case, [Path(p) for p in evidence_roots], Path(runs), dry_run=dry_run)
    console.print(Panel.fit(
        f"[bold]Case[/]: {case}\n[bold]Evidence[/]: {len(session.vault.list_registered())} artifacts\n"
        f"[bold]Mode[/]: {'DRY-RUN (simulators)' if dry_run else 'LIVE SIFT'}",
        title="DoNoHarm",
    ))

    orch = Orchestrator(session=session, model=model)
    report = orch.investigate(prompt)

    report_path = session.runs_dir / "report.md"
    report_path.write_text(report, encoding="utf-8")

    val_path = write_validation(session, report)
    val = validate(session, report)

    table = Table(title="Validation summary", show_header=True)
    table.add_column("metric"); table.add_column("value")
    table.add_row("audit chain ok", str(val.chain_ok))
    table.add_row("artifacts unchanged", str(val.artifacts_unchanged))
    table.add_row("claims total", str(val.claims_total))
    table.add_row("claims grounded", str(val.claims_grounded))
    table.add_row("claims unsupported", str(val.claims_unsupported))
    table.add_row("claims contradicted", str(val.claims_contradicted))
    console.print(table)

    cv = ClaimValidator(chain=session.chain, tool_outputs_dir=session.runs_dir / "outputs")
    verdicts = cv.validate_report(report)
    final = cv.filter_report(report, verdicts)
    final_path = session.runs_dir / "report.final.md"
    final_path.write_text(final, encoding="utf-8")

    console.print(f"[green]Report[/]: {report_path}")
    console.print(f"[green]Final report[/]: {final_path}")
    console.print(f"[green]Validation[/]: {val_path}")
    console.print(f"[green]Audit chain[/]: {session.runs_dir / 'audit.jsonl'}")


@main.command()
@click.option("--case", required=True)
@click.option("--runs", default="runs", type=click.Path())
def verify(case: str, runs: str) -> None:
    """Verify the audit chain for a case directory."""
    log = Path(runs) / case / "audit.jsonl"
    if not log.exists():
        console.print(f"[red]No audit log at {log}")
        sys.exit(2)
    from donoharm.audit import AuditChain
    chain = AuditChain(log_path=log)
    ok, bad = chain.verify()
    if ok:
        console.print(f"[green]OK[/] — chain of {len(chain.all())} entries verified")
    else:
        console.print(f"[red]BROKEN[/] at evidence_id {bad}")
        sys.exit(1)


@main.command()
@click.option("--case", required=True)
@click.option("--runs", default="runs", type=click.Path())
def report(case: str, runs: str) -> None:
    """Print the latest report and validation summary."""
    base = Path(runs) / case
    rep = base / "report.final.md"
    val = base / "validation.json"
    if rep.exists():
        console.print(rep.read_text(encoding="utf-8"))
    if val.exists():
        v = json.loads(val.read_text(encoding="utf-8"))
        console.print(Panel.fit(json.dumps({k: v[k] for k in v if k != "verdicts"}, indent=2),
                                title="Validation"))


if __name__ == "__main__":
    main()
