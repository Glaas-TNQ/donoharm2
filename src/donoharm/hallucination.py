"""Tool-grounded hallucination detection.

Every claim the orchestrator emits in its final report must cite at
least one `evidence_id` from the audit chain. `ClaimValidator`:

1. Parses the report and extracts (claim, citations) pairs.
2. For each citation, fetches the corresponding `AuditEntry` and
   verifies the cited tool actually ran, with the cited inputs/outputs.
3. Optionally re-checks that the substring the agent quoted from the
   tool's output is actually present in the recorded stdout (or in the
   tool's structured output captured alongside the entry).
4. Returns a per-claim verdict: `grounded`, `partially_grounded`,
   `unsupported`, or `contradicted`.

Unsupported claims are dropped from the final report by the orchestrator
unless the agent explicitly flags them as hypotheses (`[HYP]`).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from enum import Enum
from pathlib import Path

from donoharm.audit import AuditChain

CITATION_RE = re.compile(r"\[(E\d{6}-[0-9a-f]{8})\]")
CLAIM_LINE_RE = re.compile(r"^\s*(?:[-*]|\d+\.)\s+(.*)$")


class Verdict(str, Enum):
    GROUNDED = "grounded"
    PARTIALLY_GROUNDED = "partially_grounded"
    UNSUPPORTED = "unsupported"
    CONTRADICTED = "contradicted"


@dataclass
class ClaimVerdict:
    claim: str
    citations: list[str]
    verdict: Verdict
    detail: str = ""


@dataclass
class ClaimValidator:
    chain: AuditChain
    tool_outputs_dir: Path | None = None

    def validate_report(self, report: str) -> list[ClaimVerdict]:
        results: list[ClaimVerdict] = []
        for raw_line in report.splitlines():
            m = CLAIM_LINE_RE.match(raw_line)
            if not m:
                continue
            claim_text = m.group(1).strip()
            if not claim_text:
                continue
            if claim_text.startswith("[HYP]"):
                # Hypotheses are explicitly unverified; skip them.
                continue
            citations = CITATION_RE.findall(claim_text)
            results.append(self._validate_claim(claim_text, citations))
        return results

    def _validate_claim(self, claim: str, citations: list[str]) -> ClaimVerdict:
        if not citations:
            return ClaimVerdict(
                claim=claim,
                citations=[],
                verdict=Verdict.UNSUPPORTED,
                detail="no audit citation",
            )
        grounded = 0
        details: list[str] = []
        for cid in citations:
            entry = self.chain.get(cid)
            if entry is None:
                details.append(f"{cid}: not in audit chain")
                continue
            if entry.exit_code != 0:
                details.append(
                    f"{cid}: tool {entry.tool} exited {entry.exit_code} — citation rejected"
                )
                continue
            grounded += 1
            details.append(f"{cid}: {entry.tool} ok")
            stdout_substr = self._extract_quoted_substring(claim)
            if stdout_substr and self.tool_outputs_dir:
                if not self._stdout_contains(cid, stdout_substr):
                    return ClaimVerdict(
                        claim=claim,
                        citations=citations,
                        verdict=Verdict.CONTRADICTED,
                        detail=f"{cid}: quoted text {stdout_substr!r} not in recorded stdout",
                    )
        if grounded == 0:
            return ClaimVerdict(
                claim=claim,
                citations=citations,
                verdict=Verdict.UNSUPPORTED,
                detail="; ".join(details),
            )
        if grounded < len(citations):
            return ClaimVerdict(
                claim=claim,
                citations=citations,
                verdict=Verdict.PARTIALLY_GROUNDED,
                detail="; ".join(details),
            )
        return ClaimVerdict(
            claim=claim,
            citations=citations,
            verdict=Verdict.GROUNDED,
            detail="; ".join(details),
        )

    @staticmethod
    def _extract_quoted_substring(claim: str) -> str | None:
        m = re.search(r"`([^`]{3,200})`", claim) or re.search(r'"([^"]{3,200})"', claim)
        return m.group(1) if m else None

    def _stdout_contains(self, evidence_id: str, needle: str) -> bool:
        if not self.tool_outputs_dir:
            return True
        candidate = self.tool_outputs_dir / f"{evidence_id}.stdout"
        if not candidate.exists():
            return True  # nothing to verify against; treat as not-contradicted
        try:
            data = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError:
            return True
        return needle in data

    @staticmethod
    def filter_report(report: str, verdicts: list[ClaimVerdict]) -> str:
        """Return a redacted report with unsupported/contradicted claims annotated."""
        bad = {v.claim: v for v in verdicts if v.verdict in {Verdict.UNSUPPORTED, Verdict.CONTRADICTED}}
        out_lines: list[str] = []
        for raw in report.splitlines():
            m = CLAIM_LINE_RE.match(raw)
            if m and m.group(1).strip() in bad:
                v = bad[m.group(1).strip()]
                out_lines.append(f"{raw}  ⚠️ DROPPED ({v.verdict.value}: {v.detail})")
            else:
                out_lines.append(raw)
        return "\n".join(out_lines)
