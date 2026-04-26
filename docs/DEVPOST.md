# Devpost submission copy

Paste-ready text for the Devpost submission form fields.

## Tagline (≤200 chars)
Autonomous incident-response agent on the SANS SIFT Workstation that cannot hallucinate or alter evidence. Hash-chained audit, citation-only reports, architectural guardrails.

## Inspiration
Adversaries using AI reach full domain control in under 8 minutes. Human-paced incident response cannot keep up — but an agent that hallucinates findings or, worse, contaminates evidence is *negative value*. We wanted to find out: can autonomy and forensic integrity coexist?

## What it does
**DoNoHarm** is a Custom MCP Server wrapping ~12 SIFT DFIR tools (Volatility 3, Plaso, Sleuthkit, YARA, exiftool, ...) behind architectural guardrails, plus an orchestrator/validator agent pair driven by Claude. It triages a host case end-to-end and produces a report where every single claim cites a sealed, hash-chained audit entry. Uncited claims are dropped. Re-execution mismatches are flagged. The evidence is opened read-only and SHA-256-verified before *and* after every tool invocation.

## How we built it
- **Custom MCP Server** in Python exposes the SIFT tools as MCP tools so any MCP client (Claude Code, Cursor, Cline, custom orchestrator) can drive it.
- **EvidenceVault** enforces path containment, registers artifacts with SHA-256, locks them with `chmod -w` + `chattr +i`, and serves read-only scratch copies.
- **ToolRunner** is the single chokepoint where binaries actually execute. It validates the tool against an allow-list, validates argv shape, captures stdout/stderr, re-hashes inputs, and seals an entry into the audit chain.
- **AuditChain** is an append-only JSONL with SHA-256 prev/entry hashes. Tampering is detected on the next read.
- **ClaimValidator** parses the orchestrator's report, extracts citations, and verifies each claim against the chain. Claims with no citation are `UNSUPPORTED`. Claims whose quoted substring is absent from the cited stdout are `CONTRADICTED`.
- **Validator agent** runs as a separate post-hoc pass and re-executes a sample of high-impact tool calls to detect non-determinism.

## Challenges we ran into
1. Keeping guardrails *architectural* and not prompt-based. Solution: the orchestrator literally never sees the filesystem; it only knows registered artifact names.
2. Reproducibility on machines without SIFT installed. Solution: a deterministic simulator layer that drives the same audit/guardrail code paths from text fixtures, with every entry annotated `SIMULATED`.
3. Hallucination handling without strangling autonomy. Solution: explicit `[HYP]` lines for honest uncertainty, plus a 2-strike retry-then-degrade rule.

## Accomplishments we're proud of
- Zero unsupported, zero contradicted claims on the synthetic case (32/32 grounded, 26/27 ground-truth coverage).
- Single-byte audit-log tamper detected on the next read.
- One command to run the full pipeline offline; one Docker image to deploy on SIFT.
- Ten unit/integration tests pass in under two seconds.

## What we learned
The biggest lesson: **autonomy and forensic integrity are not in tension when guardrails live in the architecture.** Once the agent literally cannot reach raw bytes, cannot run unlisted binaries, and cannot emit uncited claims, you can let it loop freely. The remaining failure modes are honest ones — hypothesis lines, not fabrications.

## What's next for DoNoHarm
- Wider tool coverage: regripper, bulk_extractor, more Volatility plugins.
- Streaming audit log to an append-only S3 bucket with object lock.
- A "case bundle" exporter (audit chain + outputs + report + validation, signed) for chain-of-custody handoff.
- LangGraph node bindings so the same hardened MCP layer can be embedded inside multi-agent investigations.

## Built with
Python 3.10+ · Anthropic Claude API · Model Context Protocol · Volatility 3 · Plaso · Sleuthkit · YARA · exiftool · Docker · pytest

## Try it out
```bash
git clone https://github.com/<owner>/donoharm
cd donoharm
python -m pip install -r requirements.txt
PYTHONPATH=src python examples/run_investigation.py
```
