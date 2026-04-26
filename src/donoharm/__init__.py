"""DoNoHarm — Autonomous IR agent for SANS SIFT Workstation.

The package exposes:
- A Custom MCP Server (`donoharm.mcp_server`) wrapping SIFT tools behind
  architectural guardrails (read-only evidence, hash-chained audit log,
  tool-grounded claim validation).
- An orchestrator + validator agent pair (`donoharm.agent`, `donoharm.validator`).
- A CLI entry point (`donoharm.cli`).

The package name "donoharm" is a deliberate reference to the forensic
principle of evidence preservation: every action this agent takes is
logged, hashed, and bounded so that nothing it does can compromise the
investigative record.
"""

__version__ = "0.1.0"

from donoharm.audit import AuditChain, AuditEntry
from donoharm.guardrails import EvidenceVault, GuardrailViolation
from donoharm.hallucination import ClaimValidator

__all__ = [
    "AuditChain",
    "AuditEntry",
    "EvidenceVault",
    "GuardrailViolation",
    "ClaimValidator",
    "__version__",
]
