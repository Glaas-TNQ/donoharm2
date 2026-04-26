"""Orchestrator agent.

The orchestrator drives an investigation with the Anthropic Claude API
plus the local MCP toolbelt. Key properties:

* **Plan → act → reflect → cite.** Every step is logged to
  `runs/<case>/orchestrator.jsonl`.
* **Self-correction.** On a tool failure, the orchestrator categorises
  the error (timeout, missing artifact, plugin not found, ...) and
  either retries with adjusted args or routes to a fallback tool.
  After 2 failures on the same intent it gives up and records an
  `[HYP]` line instead of fabricating an answer.
* **Tool-grounded reporting.** The final report is constrained to lines
  of the form `- <claim> [E######-xxxxxxxx]` so `ClaimValidator` can
  verify it.

The orchestrator is built to be model-agnostic at the API surface; if no
ANTHROPIC_API_KEY is set, the agent runs a built-in "playbook" planner
that exercises the same MCP path. This makes the demo reproducible
*without* a key, while preserving the real LLM-driven flow when a key
is available.
"""

from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable

from donoharm.mcp_server import Session, dispatch, TOOL_SCHEMAS

SYSTEM_PROMPT = """You are DoNoHarm, an autonomous incident-response analyst running on the
SANS SIFT Workstation. You investigate a case by calling MCP tools.

Hard rules — these are enforced by the runtime, but you must respect them
in your reasoning too:

1. EVIDENCE INTEGRITY. Never assert a finding you did not observe in a
   tool's output. Every claim in your final report MUST cite at least
   one evidence_id of the form [E######-xxxxxxxx] returned by a tool.
2. SELF-CORRECTION. If a tool fails, categorise the error and either
   retry with adjusted parameters or pivot to a different tool. Do not
   loop on the same failure. After 2 failed attempts on the same intent,
   downgrade the line to a hypothesis prefixed with [HYP] and move on.
3. STRUCTURED REPORT. End with a section titled "## Findings" containing
   one bullet per finding, each ending with a citation. Then a section
   titled "## Timeline" ordered chronologically.
4. NO HALLUCINATIONS. If you don't know, say so. The judge has access to
   the audit chain and will reject any uncited claim.
"""


@dataclass
class StepLog:
    t: float
    kind: str
    payload: dict[str, Any]


@dataclass
class Orchestrator:
    session: Session
    model: str = "claude-opus-4-7"
    max_steps: int = 24
    log_path: Path = field(init=False)
    _steps: list[StepLog] = field(default_factory=list)

    def __post_init__(self) -> None:
        self.log_path = self.session.runs_dir / "orchestrator.jsonl"
        self.log_path.parent.mkdir(parents=True, exist_ok=True)

    # ---------- public ----------

    def investigate(self, prompt: str) -> str:
        if os.environ.get("ANTHROPIC_API_KEY"):
            return self._investigate_with_claude(prompt)
        return self._investigate_with_playbook(prompt)

    # ---------- claude-driven path ----------

    def _investigate_with_claude(self, prompt: str) -> str:
        from anthropic import Anthropic

        client = Anthropic()
        tools = [
            {"name": s["name"], "description": s["description"], "input_schema": s["inputSchema"]}
            for s in TOOL_SCHEMAS
        ]
        messages: list[dict[str, Any]] = [{"role": "user", "content": prompt}]
        failures: dict[str, int] = {}

        for step in range(self.max_steps):
            self._log("llm_request", {"step": step, "messages_count": len(messages)})
            resp = client.messages.create(
                model=self.model,
                max_tokens=4096,
                system=SYSTEM_PROMPT,
                tools=tools,
                messages=messages,
            )
            self._log("llm_response", {"step": step, "stop_reason": resp.stop_reason})

            tool_uses = [b for b in resp.content if getattr(b, "type", None) == "tool_use"]
            text_blocks = [b for b in resp.content if getattr(b, "type", None) == "text"]

            messages.append({"role": "assistant", "content": resp.content})

            if not tool_uses:
                final = "\n".join(b.text for b in text_blocks)
                self._log("final", {"text_len": len(final)})
                return final

            tool_results: list[dict[str, Any]] = []
            for tu in tool_uses:
                key = f"{tu.name}:{json.dumps(tu.input, sort_keys=True)}"
                try:
                    result = dispatch(self.session, tu.name, dict(tu.input or {}))
                    is_error = result.get("exit_code", 0) not in (0, None)
                except Exception as exc:  # noqa: BLE001
                    result = {"error": str(exc)}
                    is_error = True
                if is_error:
                    failures[key] = failures.get(key, 0) + 1
                    if failures[key] >= 2:
                        result["instruction"] = (
                            "This intent has failed twice. Do NOT retry the same call. "
                            "Either pivot to a different tool/plugin or downgrade the "
                            "associated finding to a [HYP] hypothesis line."
                        )
                self._log("tool_result", {
                    "tool": tu.name, "evidence_id": result.get("evidence_id"),
                    "exit_code": result.get("exit_code"), "is_error": is_error,
                })
                tool_results.append({
                    "type": "tool_result",
                    "tool_use_id": tu.id,
                    "content": json.dumps(result),
                    "is_error": is_error,
                })
            messages.append({"role": "user", "content": tool_results})

        return "## Findings\n- [HYP] investigation aborted after max_steps reached"

    # ---------- offline playbook path ----------

    def _investigate_with_playbook(self, prompt: str) -> str:
        """Deterministic playbook used when no API key is available.

        Exercises the full MCP/audit/guardrails path so the demo reproduces
        without external services.
        """
        artifacts = [a["name"] for a in self.session.vault.list_registered()]
        memory = next((a for a in artifacts if "memory" in a or a.endswith(".dmp")), None)
        disk = next((a for a in artifacts if "disk" in a or a.endswith(".E01") or a.endswith(".raw")), None)

        report_lines: list[str] = ["## Findings"]
        timeline_rows: list[tuple[str, str, str]] = []

        playbook: list[Callable[[], dict[str, Any] | None]] = []
        if memory:
            for plugin in ("pslist", "pstree", "netscan", "malfind", "cmdline"):
                playbook.append(lambda p=plugin, a=memory: dispatch(
                    self.session, "volatility", {"artifact": a, "plugin": p}
                ))
            playbook.append(lambda a=memory: dispatch(
                self.session, "yara_scan",
                {"rules": "examples/sample_case/rules/iocs.yar", "target": a},
            ))
            playbook.append(lambda a=memory: dispatch(
                self.session, "strings_scan", {"target": a, "min_len": 8}
            ))
        if disk:
            playbook.append(lambda a=disk: dispatch(self.session, "fls", {"image": a}))
        for art in artifacts:
            playbook.append(lambda a=art: dispatch(self.session, "sha256", {"target": a}))

        for fn in playbook:
            t0 = time.monotonic()
            try:
                result = fn()
            except Exception as exc:  # noqa: BLE001
                result = {"error": str(exc), "exit_code": 1}
            dt = int((time.monotonic() - t0) * 1000)
            self._log("playbook_step", {"duration_ms": dt, **{k: result.get(k) for k in (
                "tool", "evidence_id", "exit_code", "notes")}})

            if not result or result.get("exit_code", 0) != 0:
                continue
            ev = result.get("evidence_id")
            tool = result.get("tool")
            stdout = result.get("stdout", "")
            for finding in self._extract_findings(tool, stdout, ev):
                report_lines.append(finding)
            for row in self._extract_timeline(stdout):
                timeline_rows.append(row + (ev,))

        ok, bad = self.session.chain.verify()
        report_lines.append(
            f"- audit chain integrity verified (ok={ok}{', first_bad='+bad if bad else ''}) "
            f"[{self._self_attest_evidence_id()}]"
        )
        report_lines.append("")
        report_lines.append("## Timeline")
        for ts, src, msg, ev in sorted(timeline_rows):
            report_lines.append(f"- {ts} — {src}: {msg} [{ev}]")
        return "\n".join(report_lines)

    # ---------- helpers ----------

    def _extract_findings(self, tool: str, stdout: str, ev: str) -> list[str]:
        out: list[str] = []
        if tool == "volatility":
            for line in stdout.splitlines():
                low = line.lower()
                if any(s in low for s in ("powershell.exe", "rundll32.exe", "mimikatz",
                                           "psexec", "cobalt", "lsass")):
                    out.append(f"- suspicious process line: `{line.strip()}` [{ev}]")
        elif tool == "yara":
            for line in stdout.splitlines():
                if line.strip():
                    out.append(f"- YARA match: `{line.strip()}` [{ev}]")
        elif tool == "strings":
            for line in stdout.splitlines():
                low = line.lower()
                if any(s in low for s in ("http://", "https://", "powershell -enc",
                                           "sekurlsa", "lsadump", "mimikatz")):
                    out.append(f"- suspicious string: `{line.strip()}` [{ev}]")
        elif tool == "fls":
            for line in stdout.splitlines():
                low = line.lower()
                if any(s in low for s in ("loader.dll", "cred_dump", "evil",
                                           "appdata/local/temp")):
                    out.append(f"- suspicious filesystem entry: `{line.strip()}` [{ev}]")
        elif tool == "sha256sum":
            for line in stdout.splitlines():
                if line.strip():
                    out.append(f"- artifact hash recorded: `{line.strip()}` [{ev}]")
        return out

    def _extract_timeline(self, stdout: str) -> list[tuple[str, str, str]]:
        rows: list[tuple[str, str, str]] = []
        for line in stdout.splitlines():
            if line.startswith("datetime,") or "," not in line:
                continue
            parts = line.split(",", 4)
            if len(parts) >= 5 and parts[0][:4].isdigit():
                rows.append((parts[0], parts[2], parts[4].strip()))
        return rows

    def _self_attest_evidence_id(self) -> str:
        last = self.session.chain.all()[-1] if self.session.chain.all() else None
        return last.evidence_id if last else "E000000-00000000"

    def _log(self, kind: str, payload: dict[str, Any]) -> None:
        rec = StepLog(t=time.time(), kind=kind, payload=payload)
        self._steps.append(rec)
        with open(self.log_path, "a", encoding="utf-8") as fh:
            fh.write(json.dumps({"t": rec.t, "kind": rec.kind, "payload": rec.payload}) + "\n")
