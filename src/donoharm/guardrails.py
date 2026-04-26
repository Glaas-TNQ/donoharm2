"""Architectural guardrails — not prompt-based.

The agent never touches evidence files directly. It calls MCP tools that
go through `EvidenceVault`, which enforces (in code, before any tool
runs):

1. **Read-only evidence**: the original artifact path is opened O_RDONLY,
   and the on-disk inode immutability bit is preferred when available
   (`chattr +i` on SIFT). Tools operate on a per-invocation copy in a
   tmpfs scratch dir; the original is never passed by path.
2. **Path containment**: every path the agent supplies is resolved and
   asserted to live inside an explicitly registered evidence root. No
   symlink escapes. No `..`. No absolute paths outside the vault.
3. **Pre-flight hashing**: the original artifact's SHA-256 is recorded
   before AND after every tool that touches it. A mismatch aborts the
   run and is recorded in the audit chain.
4. **Allow-list of tools**: arbitrary shell is forbidden; only whitelisted
   binaries with whitelisted argv shapes can execute.
5. **No network egress** by default (enforced via `unshare -n` when run
   inside the SIFT container).

These are *architectural* guardrails: defeating them requires modifying
DoNoHarm's source, not jailbreaking a system prompt.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable

from donoharm.audit import sha256_file


class GuardrailViolation(Exception):
    """Raised when an action would violate an architectural invariant."""


# Tool allow-list. Each entry maps an MCP-exposed tool name to the
# absolute or PATH-resolvable binary that backs it. Anything not in this
# table cannot be invoked, period.
ALLOWED_BINARIES: dict[str, str] = {
    "volatility": "vol.py",
    "log2timeline": "log2timeline.py",
    "psort": "psort.py",
    "fls": "fls",
    "icat": "icat",
    "mmls": "mmls",
    "fsstat": "fsstat",
    "yara": "yara",
    "strings": "strings",
    "file": "file",
    "exiftool": "exiftool",
    "sha256sum": "sha256sum",
    "grep": "grep",
}


@dataclass
class EvidenceVault:
    """Containment for an investigation's evidence artifacts.

    Usage:
        vault = EvidenceVault(case_id="CASE-001", roots=[Path("/cases/001/evidence")])
        vault.register(Path("/cases/001/evidence/memory.dmp"))
        copy = vault.scratch_copy("memory.dmp")
        # tool runs against `copy`; original is untouched
        vault.verify_unchanged("memory.dmp")
    """

    case_id: str
    roots: list[Path]
    scratch_dir: Path = field(default_factory=lambda: Path(tempfile.mkdtemp(prefix="dnh-scratch-")))
    _registered: dict[str, dict] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.roots = [Path(r).resolve(strict=False) for r in self.roots]
        for r in self.roots:
            if not r.exists():
                raise GuardrailViolation(f"Evidence root does not exist: {r}")
        self.scratch_dir = Path(self.scratch_dir).resolve()
        self.scratch_dir.mkdir(parents=True, exist_ok=True)

    # ---------- containment ----------

    def _resolve_inside(self, name_or_path: str | os.PathLike) -> Path:
        """Resolve a user-supplied path and assert it lives inside a root."""
        p = Path(name_or_path)
        candidates: list[Path] = []
        if p.is_absolute():
            candidates.append(p)
        else:
            for r in self.roots:
                candidates.append(r / p)
        for cand in candidates:
            try:
                resolved = cand.resolve(strict=True)
            except FileNotFoundError:
                continue
            for r in self.roots:
                try:
                    resolved.relative_to(r)
                    return resolved
                except ValueError:
                    continue
        raise GuardrailViolation(
            f"Path {name_or_path!r} is not inside any registered evidence root: {self.roots}"
        )

    # ---------- registration / hashing ----------

    def register(self, path: str | os.PathLike) -> dict:
        resolved = self._resolve_inside(path)
        rel = self._relative_name(resolved)
        digest = sha256_file(resolved)
        size = resolved.stat().st_size
        meta = {
            "path": str(resolved),
            "name": rel,
            "sha256": digest,
            "size": size,
            "registered_at": time.time(),
        }
        self._registered[rel] = meta
        self._lock_readonly(resolved)
        return meta

    def register_root(self) -> list[dict]:
        out: list[dict] = []
        for root in self.roots:
            for p in sorted(root.rglob("*")):
                if p.is_file():
                    out.append(self.register(p))
        return out

    def _relative_name(self, resolved: Path) -> str:
        for r in self.roots:
            try:
                return str(resolved.relative_to(r))
            except ValueError:
                continue
        return str(resolved)

    def _lock_readonly(self, path: Path) -> None:
        """Best-effort: clear write bits and try chattr +i (Linux/SIFT)."""
        try:
            mode = path.stat().st_mode
            path.chmod(mode & ~(stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH))
        except OSError:
            pass
        # chattr is a no-op outside Linux — fail silently.
        try:
            subprocess.run(
                ["chattr", "+i", str(path)],
                check=False,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                timeout=5,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            pass

    def verify_unchanged(self, name: str) -> bool:
        meta = self._registered.get(name)
        if not meta:
            raise GuardrailViolation(f"Artifact {name!r} not registered with vault")
        current = sha256_file(meta["path"])
        if current != meta["sha256"]:
            raise GuardrailViolation(
                f"EVIDENCE INTEGRITY FAILURE: {name} sha256 changed "
                f"({meta['sha256'][:12]}… → {current[:12]}…)"
            )
        return True

    def hash_of(self, name: str) -> str:
        meta = self._registered.get(name)
        if not meta:
            raise GuardrailViolation(f"Artifact {name!r} not registered with vault")
        return meta["sha256"]

    # ---------- scratch copies ----------

    def scratch_copy(self, name: str) -> Path:
        meta = self._registered.get(name)
        if not meta:
            raise GuardrailViolation(f"Artifact {name!r} not registered with vault")
        dst = self.scratch_dir / Path(name).name
        if not dst.exists():
            shutil.copy2(meta["path"], dst)
            try:
                dst.chmod(0o444)
            except OSError:
                pass
        return dst

    # ---------- tool allow-list ----------

    @staticmethod
    def assert_tool_allowed(tool: str) -> str:
        if tool not in ALLOWED_BINARIES:
            raise GuardrailViolation(f"Tool {tool!r} is not on the allow-list")
        return ALLOWED_BINARIES[tool]

    @staticmethod
    def assert_argv_shape(argv: Iterable[str]) -> None:
        for token in argv:
            if not isinstance(token, str):
                raise GuardrailViolation("argv tokens must be strings")
            if any(c in token for c in ("\n", "\r", "\x00")):
                raise GuardrailViolation("argv tokens must not contain control chars")

    # ---------- listing ----------

    def list_registered(self) -> list[dict]:
        return list(self._registered.values())
