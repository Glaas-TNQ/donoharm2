"""DoNoHarm Custom MCP Server.

Exposes the SIFT tool wrappers as MCP tools so any MCP-compatible
agentic IDE (Claude Code, Cursor, Cline, ...) or framework (LangGraph,
AutoGen, CrewAI) can drive an investigation through the same hardened
chokepoint.

The server is intentionally thin: every tool just calls into
`donoharm.tools.*` which in turn calls `ToolRunner.run_tool` — the
guardrails and audit chain are upstream of every entry point.

Usage (stdio):
    donoharm-mcp --case CASE-001 --evidence /cases/001/evidence

Usage (programmatic, e.g. embedded in a CrewAI graph):
    from donoharm.mcp_server import build_session
    session = build_session(case_id=..., evidence_roots=[...])
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from donoharm.audit import AuditChain
from donoharm.guardrails import EvidenceVault
from donoharm.runner import ToolRunner
from donoharm.tools import dfir


@dataclass
class Session:
    case_id: str
    vault: EvidenceVault
    chain: AuditChain
    runner: ToolRunner
    runs_dir: Path


def build_session(
    case_id: str,
    evidence_roots: list[Path],
    runs_root: Path = Path("runs"),
    dry_run: bool = False,
) -> Session:
    runs_dir = Path(runs_root) / case_id
    runs_dir.mkdir(parents=True, exist_ok=True)
    vault = EvidenceVault(case_id=case_id, roots=[Path(p) for p in evidence_roots])
    vault.register_root()
    chain = AuditChain(log_path=runs_dir / "audit.jsonl")
    runner = ToolRunner(
        vault=vault,
        chain=chain,
        outputs_dir=runs_dir / "outputs",
        dry_run=dry_run,
    )
    return Session(case_id=case_id, vault=vault, chain=chain, runner=runner, runs_dir=runs_dir)


# ---------------------------------------------------------------------------
# MCP tool descriptors. Kept declarative so the same list drives both the MCP
# server registration and the unit-test/dry-run harness.
# ---------------------------------------------------------------------------

TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "list_evidence",
        "description": "List artifacts registered in the evidence vault with their SHA-256 hashes. Always safe.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "verify_chain",
        "description": "Recompute the audit hash chain. Returns ok=true if every entry's prev_hash and entry_hash check out.",
        "inputSchema": {"type": "object", "properties": {}, "additionalProperties": False},
    },
    {
        "name": "volatility",
        "description": "Run a Volatility 3 plugin (pslist, pstree, netscan, malfind, ...) against a memory image.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "artifact": {"type": "string", "description": "registered memory image name"},
                "plugin": {"type": "string", "description": "plugin name from allow-list"},
            },
            "required": ["artifact", "plugin"],
            "additionalProperties": False,
        },
    },
    {
        "name": "log2timeline",
        "description": "Build a Plaso storage file from a disk image.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "image": {"type": "string"},
                "storage": {"type": "string", "description": "output .plaso path inside the run dir"},
            },
            "required": ["image", "storage"],
        },
    },
    {
        "name": "psort",
        "description": "Convert a Plaso storage file to L2T CSV.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "storage": {"type": "string"},
                "csv": {"type": "string"},
            },
            "required": ["storage", "csv"],
        },
    },
    {
        "name": "fls",
        "description": "List files from a disk image with Sleuthkit.",
        "inputSchema": {
            "type": "object",
            "properties": {"image": {"type": "string"}},
            "required": ["image"],
        },
    },
    {
        "name": "yara_scan",
        "description": "Scan an artifact with a YARA rules file.",
        "inputSchema": {
            "type": "object",
            "properties": {"rules": {"type": "string"}, "target": {"type": "string"}},
            "required": ["rules", "target"],
        },
    },
    {
        "name": "strings_scan",
        "description": "Extract printable strings >= min_len from an artifact.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "min_len": {"type": "integer", "minimum": 4, "maximum": 64, "default": 6},
            },
            "required": ["target"],
        },
    },
    {
        "name": "file_type",
        "description": "Run libmagic `file` on an artifact.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
    },
    {
        "name": "exiftool",
        "description": "Extract metadata with exiftool.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
    },
    {
        "name": "sha256",
        "description": "Recompute SHA-256 of an artifact and record it in the audit chain.",
        "inputSchema": {
            "type": "object",
            "properties": {"target": {"type": "string"}},
            "required": ["target"],
        },
    },
]


def dispatch(session: Session, name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Synchronous dispatcher used by both the MCP server and the CLI/tests."""
    if name == "list_evidence":
        return {"artifacts": session.vault.list_registered()}
    if name == "verify_chain":
        ok, bad = session.chain.verify()
        return {"ok": ok, "first_bad_evidence_id": bad}
    if name == "volatility":
        r = dfir.volatility(session.runner, args["artifact"], args["plugin"])
    elif name == "log2timeline":
        r = dfir.log2timeline(session.runner, args["image"], args["storage"])
    elif name == "psort":
        r = dfir.psort(session.runner, args["storage"], args["csv"])
    elif name == "fls":
        r = dfir.fls(session.runner, args["image"])
    elif name == "yara_scan":
        r = dfir.yara_scan(session.runner, args["rules"], args["target"])
    elif name == "strings_scan":
        r = dfir.strings_scan(session.runner, args["target"], args.get("min_len", 6))
    elif name == "file_type":
        r = dfir.file_type(session.runner, args["target"])
    elif name == "exiftool":
        r = dfir.exiftool_meta(session.runner, args["target"])
    elif name == "sha256":
        r = dfir.sha256_check(session.runner, args["target"])
    else:
        return {"error": f"unknown tool: {name}"}
    return {
        "evidence_id": r.evidence_id,
        "tool": r.entry.tool,
        "exit_code": r.entry.exit_code,
        "duration_ms": r.entry.duration_ms,
        "stdout": r.stdout,
        "stderr": r.stderr,
        "input_hashes": r.entry.input_hashes,
        "notes": r.entry.notes,
    }


# ---------------------------------------------------------------------------
# MCP transport. We try the official `mcp` SDK; if it's not installed we fall
# back to a minimal JSON-RPC-over-stdio loop so the server is still runnable
# in a pinch.
# ---------------------------------------------------------------------------

async def _serve_mcp(session: Session) -> None:
    try:
        from mcp.server import Server
        from mcp.server.stdio import stdio_server
        from mcp.types import TextContent, Tool
    except ImportError:
        await _serve_jsonrpc_stdio(session)
        return

    server: Server = Server("donoharm")

    @server.list_tools()
    async def _list_tools() -> list[Tool]:
        return [
            Tool(name=s["name"], description=s["description"], inputSchema=s["inputSchema"])
            for s in TOOL_SCHEMAS
        ]

    @server.call_tool()
    async def _call_tool(name: str, arguments: dict[str, Any]) -> list[TextContent]:
        result = dispatch(session, name, arguments or {})
        return [TextContent(type="text", text=json.dumps(result, indent=2))]

    async with stdio_server() as (reader, writer):
        await server.run(reader, writer, server.create_initialization_options())


async def _serve_jsonrpc_stdio(session: Session) -> None:
    """Minimal JSON-RPC fallback. One request per line on stdin → response per line on stdout."""
    loop = asyncio.get_event_loop()
    while True:
        line = await loop.run_in_executor(None, sys.stdin.readline)
        if not line:
            return
        try:
            req = json.loads(line)
        except json.JSONDecodeError:
            continue
        method = req.get("method")
        params = req.get("params") or {}
        rid = req.get("id")
        if method == "tools/list":
            result = {"tools": TOOL_SCHEMAS}
        elif method == "tools/call":
            result = dispatch(session, params.get("name"), params.get("arguments") or {})
        else:
            result = {"error": f"unknown method: {method}"}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, "result": result}) + "\n")
        sys.stdout.flush()


def run() -> None:
    parser = argparse.ArgumentParser("donoharm-mcp")
    parser.add_argument("--case", required=True, help="case id, e.g. CASE-001")
    parser.add_argument("--evidence", action="append", required=True,
                        help="evidence root directory (repeatable)")
    parser.add_argument("--runs", default="runs", help="parent dir for run artifacts")
    parser.add_argument("--dry-run", action="store_true",
                        help="use deterministic simulators instead of real SIFT binaries")
    args = parser.parse_args()
    session = build_session(
        case_id=args.case,
        evidence_roots=[Path(p) for p in args.evidence],
        runs_root=Path(args.runs),
        dry_run=args.dry_run,
    )
    asyncio.run(_serve_mcp(session))


if __name__ == "__main__":
    run()
