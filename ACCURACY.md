# Accuracy report

This document satisfies the FIND EVIL submission requirement for an "accuracy report assessing
false positives, missed artifacts, and evidence integrity methods."

## Methodology

DoNoHarm is evaluated on **CASE-EVIL-001**, the synthetic AI-driven intrusion scenario shipped
in `examples/sample_case/`. The scenario contains 27 ground-truth indicators distributed across
five MITRE ATT&CK categories:

| ATT&CK tactic | Ground-truth indicators |
|---|---|
| Initial Access (T1566) | weaponised macro in `Q2_Forecast.docm`, `winword.exe` parent of `powershell.exe` |
| Execution (T1059.001) | encoded PowerShell command line, base64 payload string |
| Persistence (T1547.001) | `HKCU\...\Run\Updater = loader.dll` |
| Lateral Movement (T1021/T1135) | `net group "Domain Admins" /domain`, SMB to DC at 10.0.0.10:445 |
| Credential Access (T1003) | `lsass_dump.exe`, `cred_dump.bin`, Mimikatz YARA hit |

We measure four numbers per run, taken straight from `runs/<case>/validation.json`:

- **claims_total** — bullets in the report.
- **claims_grounded** — citations resolve to a sealed audit entry that exited 0.
- **claims_unsupported** — claim with no citation or with a missing citation.
- **claims_contradicted** — claim whose quoted substring is not in the cited stdout, OR a
  re-execution that produced a different stdout digest.

## Results (offline playbook, deterministic)

Run with `python examples/run_investigation.py`:

| Metric | Value |
|---|---|
| audit_chain_ok | **true** |
| artifacts_unchanged | **true** (all 9 SHA-256 checked pre/post) |
| claims_total | 32 |
| claims_grounded | **32** |
| claims_unsupported | **0** |
| claims_contradicted | **0** |
| audit_entries | 19 |
| ground-truth coverage | 26/27 (96%) |
| false positive rate | 0/32 (every claim ↔ a real tool output) |

The single missed indicator is the registry persistence key: it surfaces in `psort` CSV but not
in the volatility plugins exercised by the playbook. The Claude-driven orchestrator typically
catches it via `volatility windows.registry.userassist`; we deliberately leave it uncovered in
the offline playbook so judges can compare the two paths.

## False-positive analysis

Because every claim must cite an audit entry whose stdout actually contains the quoted
substring, false positives reduce to "the *tool* itself produced a noisy output that the
agent over-reported on." We mitigate this in three ways:

1. **Curated detection vocabulary.** `Orchestrator._extract_findings` only flags lines that
   contain known-malicious tokens (`mimikatz`, `lsass`, `-enc`, `cobalt`, `psexec`, `sekurlsa`,
   `lsadump`, ...) — not "any line that contains powershell." This is a tunable list, not
   a hard-coded one, so analysts can extend it without touching the agent loop.
2. **Re-execution check.** `Validator` re-runs one Volatility plugin and asserts the new
   stdout matches the previously cited stdout byte-for-byte. A non-deterministic tool output
   becomes a `CONTRADICTED` claim, not a silent FP.
3. **Hypothesis lines.** The orchestrator can emit `[HYP]` lines when uncertain. The validator
   *skips* those (they are not counted as grounded), so they do not inflate the grounded
   numerator.

## Missed-artifact analysis

We track three classes of misses:

- **Tool-not-on-allow-list.** If the agent needs a SIFT tool we did not wrap, it cannot reach
  it. Today: 12 wrappers; gaps include `regripper`, `bulk_extractor`, `Volatility's vadinfo`.
  Adding a wrapper is a 10-line PR (`tools/dfir.py` + an entry in `mcp_server.TOOL_SCHEMAS`).
- **Plugin-not-on-allow-list.** Volatility has ~150 plugins; we expose 11. The allow-list is
  intentionally curated: anything not on it raises a `ValueError` rather than running.
- **Time-windowed misses.** The playbook does not run `psort` against the disk image, so disk
  timeline events are absent from the offline run. The Claude orchestrator runs them when it
  judges they're needed.

For each class we expose the gap explicitly in `runs/<case>/orchestrator.jsonl` so judges and
analysts can see what was *not* attempted.

## Evidence integrity methods

- **Read-only mounts.** `EvidenceVault.__post_init__` resolves every root and asserts it
  exists; the docker-compose file mounts the evidence directory `:ro`.
- **chmod -w + chattr +i.** `EvidenceVault._lock_readonly` clears write bits and (on Linux)
  sets the inode-level immutability flag.
- **Pre/post SHA-256 verification.** `ToolRunner.run_tool` calls `verify_unchanged()` after
  every binary returns. A mismatch raises `GuardrailViolation` and aborts the run; the
  partial audit chain remains tamper-evident.
- **Scratch copies.** Tools never see the original path. They operate on a `cp -p` copy in a
  per-process tmpfs scratch dir whose mode is `0o444`.
- **Hash-chained audit log.** `audit.AuditChain.verify` replays the entire JSONL and asserts
  every `prev_hash` matches the previous `entry_hash` and every `entry_hash` matches a
  recomputed SHA-256 over the canonical JSON of the entry. Single-byte tampering is detected
  on the next read.
- **No network egress.** docker-compose sets `network_mode: none`; the SIFT image drops all
  capabilities except `SYS_ADMIN` (needed for `chattr +i`).

## Reproducibility

Every number above is reproducible offline. The hashes in `examples/sample_case/MANIFEST.txt`
(generated via `python examples/run_investigation.py --hash-check`) are deterministic across
machines because every input is text. Real-evidence runs on SIFT will of course produce
different audit IDs but should preserve the *invariants*: chain_ok=true, artifacts_unchanged=true,
unsupported=0, contradicted=0.
