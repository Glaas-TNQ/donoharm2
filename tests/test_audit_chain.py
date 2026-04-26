from pathlib import Path

from donoharm.audit import AuditChain


def test_chain_appends_and_verifies(tmp_path: Path) -> None:
    chain = AuditChain(log_path=tmp_path / "audit.jsonl")
    e1 = chain.append("volatility", {"argv": ["-q", "pslist"]}, {"mem.dmp": "a" * 64}, {})
    e2 = chain.append("yara", {"argv": ["-r", "rules.yar", "mem"]}, {"mem.dmp": "a" * 64}, {})
    assert e1.seq == 1 and e2.seq == 2
    assert e2.prev_hash == e1.entry_hash
    ok, bad = chain.verify()
    assert ok and bad is None


def test_chain_detects_tampering(tmp_path: Path) -> None:
    chain = AuditChain(log_path=tmp_path / "audit.jsonl")
    chain.append("volatility", {"argv": ["-q", "pslist"]}, {}, {})
    chain.append("yara", {"argv": []}, {}, {})
    raw = (tmp_path / "audit.jsonl").read_text().splitlines()
    raw[0] = raw[0].replace("pslist", "pstree")  # tamper
    (tmp_path / "audit.jsonl").write_text("\n".join(raw) + "\n")
    chain2 = AuditChain(log_path=tmp_path / "audit.jsonl")
    ok, bad = chain2.verify()
    assert not ok
    assert bad is not None
