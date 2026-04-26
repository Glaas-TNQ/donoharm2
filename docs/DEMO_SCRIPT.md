# Demo video script (≤5 minutes)

> Recorded narration for the FIND EVIL submission. Timestamps are guidance.

## 0:00 — 0:30 · Hook

> **Voiceover:** "Adversaries with AI reach domain admin in under 8 minutes. Defenders need
> agents that move at the same speed — but an agent that hallucinates a finding, or worse,
> alters the evidence, is *negative* value. This is **DoNoHarm**: an autonomous incident
> response agent for the SANS SIFT Workstation, built around one principle borrowed from
> medicine. *First, do no harm to the evidence.*"

[Cut to the README's TL;DR section.]

## 0:30 — 1:15 · Architecture in 45 seconds

[Show `ARCHITECTURE.md` diagram on screen.]

> "DoNoHarm is a Custom MCP Server. The orchestrator agent — running on Claude — never sees
> the filesystem directly. Every action goes through four trust boundaries:
> the container with no network, the EvidenceVault that locks files read-only and verifies
> SHA-256 before and after every tool, the ToolRunner with an allow-list of binaries and
> argv shapes, and the AuditChain — a SHA-256 hash-chained JSONL log."

> "The validator runs as a separate pass. It re-derives every claim from the audit chain
> only. Even a fully-jailbroken orchestrator cannot fabricate a finding."

## 1:15 — 2:30 · Live run

[Terminal recording. Type:]

```bash
python examples/run_investigation.py
```

> "This is CASE-EVIL-001 — a synthetic AI-driven intrusion. Macro in a Word doc, encoded
> PowerShell, rundll32 loader from a UNC path, C2 over HTTPS, LSASS dump, domain-admin
> enumeration. Nine artifacts in evidence."

[Output appears.]

> "Five seconds. Nineteen audit entries. Thirty-two grounded claims. Zero unsupported,
> zero contradicted. Result: PASS. Let's open the report."

[Open `runs/CASE-EVIL-001/report.final.md`.]

> "Every line ends with an evidence_id. That ID points to a sealed entry in the audit chain
> — argv, exit code, input and output SHA-256, stdout digest, timing. Every claim is
> traceable to a specific tool execution."

## 2:30 — 3:30 · Evidence integrity demo

[Open `runs/CASE-EVIL-001/audit.jsonl`. Pretty-print one entry.]

> "Look at the input_hashes field. memory.dmp hashed before the tool ran. The vault
> re-hashed it after — verify_unchanged. If the agent had altered evidence, the run would
> have aborted with a guardrail violation."

[Tamper with the audit log: edit one byte.]

```bash
sed -i 's/pslist/pstree/' runs/CASE-EVIL-001/audit.jsonl
donoharm verify --case CASE-EVIL-001
```

> "Single-byte tamper. Chain rejects it on the very next read. This is what 'audit trail
> quality' looks like."

[Restore the file. Re-run verify, now PASS.]

## 3:30 — 4:15 · Hallucination defence

[Open `report.final.md`, point to a `⚠️ DROPPED` line — for the demo, edit the orchestrator
to inject a fake claim, re-run, show the drop.]

> "I injected a hallucinated claim — `attacker exfiltrated 4GB`. No citation, so the
> ClaimValidator drops it from the final report and stamps it UNSUPPORTED. This is
> architectural, not prompt-based. The agent literally cannot smuggle a finding past the
> validator."

## 4:15 — 4:50 · Real SIFT swap-in

[Show `DEPLOYMENT.md` SIFT section.]

> "In dry-run mode the simulators produce realistic, deterministic output so judges can
> reproduce the demo offline. On a real SIFT image, the same code calls real Volatility 3,
> Plaso, Sleuthkit, YARA. Audit entries lose the `SIMULATED` note. No code changes."

## 4:50 — 5:00 · Close

> "DoNoHarm. Autonomous, citation-only, tamper-evident. Built for FIND EVIL. Code is MIT,
> link in the description. Thank you."

---

## Recording checklist

- [ ] 1080p screen capture, system audio off (terminal narration only).
- [ ] Use `asciinema` for the terminal section, then convert to MP4 at 2× speed for tighter
      pacing.
- [ ] Title card 0–3s, end card 4:55–5:00 with repo URL.
- [ ] Upload as unlisted YouTube + attach link to Devpost submission.
