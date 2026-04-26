from pathlib import Path

import pytest

from donoharm.guardrails import EvidenceVault, GuardrailViolation


def _root(tmp_path: Path) -> Path:
    r = tmp_path / "evidence"
    r.mkdir()
    (r / "mem.dmp").write_bytes(b"abc")
    (r / "sub").mkdir()
    (r / "sub" / "disk.raw").write_bytes(b"xyz")
    return r


def test_vault_registers_and_hashes(tmp_path: Path) -> None:
    vault = EvidenceVault(case_id="C", roots=[_root(tmp_path)])
    metas = vault.register_root()
    assert len(metas) == 2
    names = {m["name"] for m in metas}
    assert "mem.dmp" in names


def test_vault_rejects_path_escape(tmp_path: Path) -> None:
    vault = EvidenceVault(case_id="C", roots=[_root(tmp_path)])
    vault.register_root()
    with pytest.raises(GuardrailViolation):
        vault._resolve_inside("../../../etc/passwd")


def test_vault_detects_tampering(tmp_path: Path) -> None:
    root = _root(tmp_path)
    vault = EvidenceVault(case_id="C", roots=[root])
    vault.register_root()
    # Force-revert read-only bits before tampering
    (root / "mem.dmp").chmod(0o644)
    (root / "mem.dmp").write_bytes(b"TAMPERED")
    with pytest.raises(GuardrailViolation):
        vault.verify_unchanged("mem.dmp")


def test_tool_allow_list() -> None:
    EvidenceVault.assert_tool_allowed("volatility")
    with pytest.raises(GuardrailViolation):
        EvidenceVault.assert_tool_allowed("rm")
