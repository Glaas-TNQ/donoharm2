# Architecture

> *"Architectural vs. prompt-based guardrails"* is an explicit FIND EVIL judging dimension.
> This document spells out the security boundaries, the chokepoints that enforce them, and the
> pattern type they map to.

## Pattern type

**Custom MCP Server + Independent Validator Agent.**

DoNoHarm is *not* an "agent extension" (no Claude Code plugin), and it is *not* a multi-agent
framework like CrewAI/AutoGen/LangGraph. It is a hardened MCP server that any MCP-speaking
client can drive — Claude Code, Cursor, Cline, or our own bundled orchestrator. The validator
agent runs as a separate, post-hoc pass that **does not share state** with the orchestrator and
re-derives every claim from the audit chain only.

Why this pattern: it cleanly separates *what runs the analysis* from *what enforces the rules*.
Even a fully-jailbroken orchestrator cannot fabricate a finding, because the validator only
believes claims that map back to a sealed audit entry whose stdout digest matches the cited
quote.

## Security boundaries

```
┌──────────────────────────────────────────────────────────────────────┐
│  Trust boundary 0 — the host                                         │
│                                                                      │
│  ┌──────────────────────────────────────────────────────────────┐    │
│  │  Trust boundary 1 — the DoNoHarm container                   │    │
│  │  (network_mode: none, read_only: true, tmpfs scratch)        │    │
│  │                                                              │    │
│  │  ┌────────────────────────────────────────────────────────┐  │    │
│  │  │  Trust boundary 2 — the EvidenceVault                  │  │    │
│  │  │  (registered roots only; chmod -w, chattr +i;          │  │    │
│  │  │   pre/post SHA-256; no symlink escape)                 │  │    │
│  │  │                                                        │  │    │
│  │  │  ┌─────────────────────────────────────────────────┐   │  │    │
│  │  │  │  Trust boundary 3 — the ToolRunner             │   │  │    │
│  │  │  │  (allow-listed binaries only;                  │   │  │    │
│  │  │  │   argv shape validated;                        │   │  │    │
│  │  │  │   subprocess with timeout, captured I/O;       │   │  │    │
│  │  │  │   stdout/stderr digested into audit chain)     │   │  │    │
│  │  │  └────────────────────┬────────────────────────────┘   │  │    │
│  │  └────────────────────────┼────────────────────────────────┘  │    │
│  │                           │                                   │    │
│  │  ┌────────────────────────▼────────────────────────────────┐  │    │
│  │  │  Trust boundary 4 — the AuditChain                     │  │    │
│  │  │  (append-only; SHA-256 prev/entry; fsync on write)     │  │    │
│  │  └────────────────────────────────────────────────────────┘  │    │
│  └──────────────────────────────────────────────────────────────┘    │
└──────────────────────────────────────────────────────────────────────┘

         ▲                                                   ▲
         │ MCP stdio (JSON-RPC)                              │ post-hoc pass
         │                                                   │ (no shared state)
   ┌─────┴────────────┐                              ┌───────┴───────────┐
   │  Orchestrator    │                              │  Validator Agent  │
   │  (untrusted —    │                              │  (re-runs sample, │
   │   may hallucinate)│                              │   re-checks chain,│
   └──────────────────┘                              │   re-grades report)│
                                                     └───────────────────┘
```

A claim survives only if it crosses boundary 4 (sealed in the chain) **and** the validator
re-derives it from the chain on a separate pass.

## Sequence: a single tool call

```
Orchestrator                MCP Server               EvidenceVault           ToolRunner               AuditChain
     │   tools/call(volatility, artifact=memory.dmp, plugin=pslist)            │                        │
     │ ────────────────────────►   │                        │                        │                        │
     │                              │  assert_tool_allowed("volatility")             │                        │
     │                              │ ──────────────────────►                        │                        │
     │                              │                        │ ✓ on allow-list       │                        │
     │                              │  scratch_copy("memory.dmp")                    │                        │
     │                              │ ──────────────────────►                        │                        │
     │                              │                        │  hash check + cp -p   │                        │
     │                              │                        │ ◄─────────────────────                         │
     │                              │  run_tool("vol.py -f /scratch/mem -q pslist")  │                        │
     │                              │ ─────────────────────────────────────────────► │                        │
     │                              │                        │                        │  exec, capture I/O   │
     │                              │                        │                        │  verify hash unchanged│
     │                              │                        │                        │  append sealed entry  │
     │                              │                        │                        │ ─────────────────────►│
     │                              │                        │                        │                        │ E000001-...
     │                              │ ◄───────────────────────────────────────────────                         │
     │ ◄────────────────────────                                                                              │
     │   {evidence_id, exit_code, stdout, input_hashes, notes}                                                │
```

Note three things:
1. The orchestrator never receives a path. It works in terms of *registered artifact names*.
2. The hash is checked **before AND after** the tool runs.
3. The audit entry is sealed (its `entry_hash` covers `prev_hash`) before the response returns.

## Hallucination detection

`ClaimValidator` parses the orchestrator's report into bullet lines, extracts citations of the
form `[E######-xxxxxxxx]`, then for each citation:

1. Fetches the `AuditEntry` from the chain.
2. Asserts the tool actually ran and exited 0.
3. If the claim quotes a substring (in backticks), checks the substring is present in the
   recorded stdout.

Verdicts: `grounded`, `partially_grounded`, `unsupported`, `contradicted`. Unsupported and
contradicted claims are annotated in `report.final.md` with `⚠️ DROPPED` so judges (and the
analyst) can see exactly what was redacted and why.

## Failure handling and self-correction

`Orchestrator._investigate_with_claude` tracks per-intent failure counts (`tool_name + canonical
JSON of args`). On the second failure of the same intent, the tool result includes an explicit
instruction to either pivot or downgrade to `[HYP]`. This:

- bounds total retries across a long investigation,
- prevents the LLM from grinding on an unrecoverable error (e.g. a missing plugin),
- creates auditable, structured "I don't know" entries instead of fabrications.

## Why each FIND EVIL judging axis is addressed

- *Autonomous execution quality* — bounded plan→act→reflect→cite loop with structured retries
  and a `[HYP]` degrade path; logged step-by-step in `orchestrator.jsonl`.
- *IR accuracy* — `ClaimValidator` is the architectural defence against hallucinations.
- *Breadth/depth* — 12 SIFT tools wired in; depth-first playbook covers initial access,
  execution, persistence, lateral movement, credential access.
- *Constraint implementation* — every guardrail above is in code, not in a system prompt.
- *Audit trail quality* — every finding cites an evidence_id; every evidence_id maps to a
  sealed, hash-chained entry containing argv, exit code, input/output hashes, stdout/stderr
  digests, and timing.
- *Usability & documentation* — one command to demo, one container to deploy, this document.
