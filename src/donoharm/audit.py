"""Hash-chained, append-only audit log for forensic traceability.

Each entry records:
- monotonic sequence number
- ISO-8601 UTC timestamp (microsecond precision)
- SHA-256 of the previous entry (genesis = 64 zero bytes)
- tool name + parameters (canonical JSON)
- input artifact hashes (so we can prove the agent saw exactly these bytes)
- output artifact hashes
- exit status, stdout/stderr digests
- a unique evidence_id used by the agent to cite the entry

The chain is the *only* source of truth used by `ClaimValidator` to
ground agent assertions. If a finding isn't traceable to an audit entry,
it's treated as a hallucination.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS_HASH = "0" * 64


def _utcnow() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="microseconds")


def sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def canonical_json(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")


@dataclass
class AuditEntry:
    seq: int
    timestamp: str
    evidence_id: str
    tool: str
    params: dict[str, Any]
    input_hashes: dict[str, str]
    output_hashes: dict[str, str]
    stdout_sha256: str
    stderr_sha256: str
    exit_code: int
    duration_ms: int
    prev_hash: str
    entry_hash: str = ""
    notes: str = ""

    def compute_hash(self) -> str:
        payload = {k: v for k, v in asdict(self).items() if k != "entry_hash"}
        return sha256_bytes(canonical_json(payload))

    def seal(self) -> "AuditEntry":
        self.entry_hash = self.compute_hash()
        return self


@dataclass
class AuditChain:
    """Append-only JSONL hash chain. Thread-safe."""

    log_path: Path
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)
    _last_hash: str = GENESIS_HASH
    _seq: int = 0

    def __post_init__(self) -> None:
        self.log_path = Path(self.log_path)
        self.log_path.parent.mkdir(parents=True, exist_ok=True)
        if self.log_path.exists():
            self._replay()

    def _replay(self) -> None:
        with open(self.log_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                self._last_hash = obj["entry_hash"]
                self._seq = max(self._seq, obj["seq"])

    def append(
        self,
        tool: str,
        params: dict[str, Any],
        input_hashes: dict[str, str],
        output_hashes: dict[str, str],
        stdout: bytes = b"",
        stderr: bytes = b"",
        exit_code: int = 0,
        duration_ms: int = 0,
        notes: str = "",
    ) -> AuditEntry:
        with self._lock:
            self._seq += 1
            entry = AuditEntry(
                seq=self._seq,
                timestamp=_utcnow(),
                evidence_id=f"E{self._seq:06d}-{uuid.uuid4().hex[:8]}",
                tool=tool,
                params=params,
                input_hashes=input_hashes,
                output_hashes=output_hashes,
                stdout_sha256=sha256_bytes(stdout),
                stderr_sha256=sha256_bytes(stderr),
                exit_code=exit_code,
                duration_ms=duration_ms,
                prev_hash=self._last_hash,
                notes=notes,
            ).seal()
            with open(self.log_path, "a", encoding="utf-8") as fh:
                fh.write(json.dumps(asdict(entry)) + "\n")
                fh.flush()
                os.fsync(fh.fileno())
            self._last_hash = entry.entry_hash
            return entry

    def verify(self) -> tuple[bool, str | None]:
        """Recompute the chain. Returns (ok, first_bad_evidence_id)."""
        prev = GENESIS_HASH
        with open(self.log_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                stored = obj["entry_hash"]
                if obj["prev_hash"] != prev:
                    return False, obj["evidence_id"]
                payload = {k: v for k, v in obj.items() if k != "entry_hash"}
                recomputed = sha256_bytes(canonical_json(payload))
                if recomputed != stored:
                    return False, obj["evidence_id"]
                prev = stored
        return True, None

    def get(self, evidence_id: str) -> AuditEntry | None:
        with open(self.log_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                obj = json.loads(line)
                if obj["evidence_id"] == evidence_id:
                    return AuditEntry(**obj)
        return None

    def all(self) -> list[AuditEntry]:
        out: list[AuditEntry] = []
        if not self.log_path.exists():
            return out
        with open(self.log_path, "r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                out.append(AuditEntry(**json.loads(line)))
        return out
