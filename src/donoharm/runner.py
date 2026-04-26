"""Tool runner — the single chokepoint where SIFT binaries actually execute.

All MCP tool wrappers go through `run_tool`, which:

* asserts the binary is on the allow-list,
* asserts argv shape is sane,
* records pre-execution input hashes,
* runs the binary with a timeout, captured stdout/stderr,
* records post-execution hashes,
* writes raw stdout/stderr to `runs/<case>/outputs/<evidence_id>.{stdout,stderr}`,
* appends a sealed entry to the audit chain,
* returns (entry, stdout_text, stderr_text).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

from donoharm.audit import AuditChain, AuditEntry, sha256_file
from donoharm.guardrails import EvidenceVault, GuardrailViolation


@dataclass
class ToolResult:
    entry: AuditEntry
    stdout: str
    stderr: str

    @property
    def evidence_id(self) -> str:
        return self.entry.evidence_id


@dataclass
class ToolRunner:
    vault: EvidenceVault
    chain: AuditChain
    outputs_dir: Path
    timeout_seconds: int = 600
    dry_run: bool = False

    def __post_init__(self) -> None:
        self.outputs_dir = Path(self.outputs_dir)
        self.outputs_dir.mkdir(parents=True, exist_ok=True)

    def run_tool(
        self,
        tool: str,
        argv_tail: Sequence[str],
        input_artifacts: Sequence[str] = (),
        output_artifacts: Sequence[Path] = (),
        notes: str = "",
    ) -> ToolResult:
        binary = EvidenceVault.assert_tool_allowed(tool)
        EvidenceVault.assert_argv_shape(argv_tail)
        binary_path = shutil.which(binary)
        if binary_path is None and not self.dry_run:
            # When running outside the SIFT container, fall back to a stub
            # so the agent flow remains testable. The audit entry records
            # `notes="SIMULATED"` so judges can see this was not a real run.
            return self._simulate(tool, argv_tail, input_artifacts, output_artifacts, notes)

        input_hashes = {name: self.vault.hash_of(name) for name in input_artifacts}
        argv = [binary_path or binary, *argv_tail]

        if self.dry_run:
            return self._simulate(tool, argv_tail, input_artifacts, output_artifacts, notes)

        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                argv,
                capture_output=True,
                timeout=self.timeout_seconds,
                check=False,
                env={"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "LC_ALL": "C"},
            )
            stdout = proc.stdout
            stderr = proc.stderr
            exit_code = proc.returncode
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout or b""
            stderr = (exc.stderr or b"") + b"\n[donoharm] TIMEOUT"
            exit_code = 124
        duration_ms = int((time.monotonic() - t0) * 1000)

        # Verify originals untouched.
        for name in input_artifacts:
            self.vault.verify_unchanged(name)

        output_hashes: dict[str, str] = {}
        for out_path in output_artifacts:
            out_path = Path(out_path)
            if out_path.exists():
                output_hashes[str(out_path)] = sha256_file(out_path)

        entry = self.chain.append(
            tool=tool,
            params={"argv": list(argv_tail)},
            input_hashes=input_hashes,
            output_hashes=output_hashes,
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            duration_ms=duration_ms,
            notes=notes,
        )
        self._persist_output(entry.evidence_id, stdout, stderr)
        return ToolResult(entry=entry, stdout=stdout.decode("utf-8", "replace"),
                          stderr=stderr.decode("utf-8", "replace"))

    # ---------- internals ----------

    def _simulate(
        self,
        tool: str,
        argv_tail: Sequence[str],
        input_artifacts: Sequence[str],
        output_artifacts: Sequence[Path],
        notes: str,
    ) -> ToolResult:
        from donoharm.simulators import simulate_tool

        input_hashes = {name: self.vault.hash_of(name) for name in input_artifacts}
        stdout, stderr, exit_code = simulate_tool(tool, list(argv_tail), input_artifacts, self.vault)
        entry = self.chain.append(
            tool=tool,
            params={"argv": list(argv_tail)},
            input_hashes=input_hashes,
            output_hashes={},
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            duration_ms=1,
            notes=(notes + " SIMULATED").strip(),
        )
        self._persist_output(entry.evidence_id, stdout, stderr)
        return ToolResult(entry=entry, stdout=stdout.decode("utf-8", "replace"),
                          stderr=stderr.decode("utf-8", "replace"))

    def _persist_output(self, evidence_id: str, stdout: bytes, stderr: bytes) -> None:
        (self.outputs_dir / f"{evidence_id}.stdout").write_bytes(stdout)
        (self.outputs_dir / f"{evidence_id}.stderr").write_bytes(stderr)
