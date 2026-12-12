"""Storage atomicity, verification, pinned STH consistency, and 360-mutation tests."""

from __future__ import annotations

import sqlite3
import sys
from pathlib import Path

import pytest

from chainlens.crypto.keys import generate_keypair, load_private_key
from chainlens.eval.mutate import run_mutation_suite
from chainlens.models import Finding
from chainlens.parsers.syslog import parse_syslog_file
from chainlens.storage import db as db_mod
from chainlens.storage.db import connect_db, ingest_parse_result, save_findings
from chainlens.storage.verify import (
    export_checkpoint,
    prove_leaf_inclusion,
    prove_tree_consistency,
    verify_inclusion_bundle,
    verify_ledger,
)


def _build_sample_ledger(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    priv_path, pub_path = generate_keypair(tmp_path / "keys")
    priv = load_private_key(priv_path)
    db_path = tmp_path / "case.db"

    log1 = tmp_path / "auth1.log"
    log1.write_bytes(
        b"Jan 15 08:00:01 h1 sshd[1]: Failed password for alice from 1.2.3.4 port 22 ssh2\n"
        b"Jan 15 08:00:02 h1 sshd[2]: Failed password for alice from 1.2.3.4 port 22 ssh2\n"
        b"Jan 15 08:00:03 h1 sshd[3]: Accepted password for alice from 1.2.3.4 port 22 ssh2\n"
    )
    ingest_parse_result(db_path, parse_syslog_file(log1, year=2026, tz="UTC"), priv)
    ckpt_path = tmp_path / "checkpoint_1.sth.json"
    export_checkpoint(db_path, ckpt_path)

    log2 = tmp_path / "auth2.log"
    log2.write_bytes(
        b"Jan 15 09:00:01 h1 sudo: alice : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/bin/cat\n"
        b"Jan 15 09:00:02 h1 useradd[99]: new user: name=backdoor, UID=1005\n"
    )
    ingest_parse_result(db_path, parse_syslog_file(log2, year=2026, tz="UTC"), priv)
    save_findings(
        db_path,
        [
            Finding(
                rule_id="CL-003",
                mitre_id="T1136.001",
                title="Account Created",
                severity="medium",
                experimental=False,
                leaf_indices=[6],
                timestamp_utc="2026-01-15T09:00:02.000000Z",
                host="h1",
                user="backdoor",
                summary="Created backdoor",
                details={},
            )
        ],
    )
    return db_path, priv_path, pub_path, ckpt_path


def test_ledger_verify_inclusion_consistency_and_triggers(tmp_path: Path) -> None:
    db_path, _, pub_path, ckpt_path = _build_sample_ledger(tmp_path)

    report = verify_ledger(db_path, pub_path, pinned_sth_path=ckpt_path)
    assert report.ok is True
    assert report.tree_size == 7  # 2 evidence_sources + 5 events
    assert report.sth_count == 2
    assert report.pinned_sth_checked is True

    # Inclusion proof verification
    bundle = prove_leaf_inclusion(db_path, 2)
    assert verify_inclusion_bundle(bundle, pub_path) is True
    bundle["canonical_json"] = bundle["canonical_json"].replace("alice", "mallory")
    assert verify_inclusion_bundle(bundle, pub_path) is False

    # Consistency proof bundle
    cons = prove_tree_consistency(db_path, 4, 7)
    assert cons["old_size"] == 4
    assert cons["new_size"] == 7

    # Append-only SQLite triggers block accidental direct updates/deletes
    conn = sqlite3.connect(db_path)
    try:
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("UPDATE events SET user = 'evil' WHERE leaf_index = 2")
        with pytest.raises(sqlite3.DatabaseError, match="append-only"):
            conn.execute("DELETE FROM evidence_sources WHERE leaf_index = 0")
    finally:
        conn.close()


def test_atomic_ingest_rollback_on_duplicate_evidence(tmp_path: Path) -> None:
    db_path, priv_path, pub_path, _ = _build_sample_ledger(tmp_path)
    priv = load_private_key(priv_path)

    # Re-ingesting exact same auth1.log fails cleanly without leaving partial state
    with pytest.raises(ValueError, match="already ingested"):
        ingest_parse_result(
            db_path,
            parse_syslog_file(tmp_path / "auth1.log", year=2026, tz="UTC"),
            priv,
        )
    report = verify_ledger(db_path, pub_path)
    assert report.ok is True
    assert report.tree_size == 7


def test_forged_rebuilt_db_caught_by_pinned_sth(tmp_path: Path) -> None:
    db_path, priv_path, pub_path, ckpt_path = _build_sample_ledger(tmp_path)
    priv = load_private_key(priv_path)

    # Attacker steals signing.key, deletes an old event, rebuilds a valid DB from scratch
    forged_db = tmp_path / "forged.db"
    forged_log = tmp_path / "auth1_tampered.log"
    forged_log.write_bytes(
        b"Jan 15 08:00:01 h1 sshd[1]: Failed password for mallory from 1.2.3.4 port 22 ssh2\n"
        b"Jan 15 08:00:02 h1 sshd[2]: Failed password for alice from 1.2.3.4 port 22 ssh2\n"
        b"Jan 15 08:00:03 h1 sshd[3]: Accepted password for alice from 1.2.3.4 port 22 ssh2\n"
    )
    ingest_parse_result(forged_db, parse_syslog_file(forged_log, year=2026, tz="UTC"), priv)
    ingest_parse_result(
        forged_db,
        parse_syslog_file(tmp_path / "auth2.log", year=2026, tz="UTC"),
        priv,
    )

    # Without pinned STH, forged DB looks internally consistent
    assert verify_ledger(forged_db, pub_path).ok is True
    # With off-host pinned STH, consistency proof fails immediately
    pinned_report = verify_ledger(forged_db, pub_path, pinned_sth_path=ckpt_path)
    assert pinned_report.ok is False
    assert any(f.kind == "pinned_sth_consistency_failure" for f in pinned_report.failures)


def test_randomized_360_database_mutations(tmp_path: Path) -> None:
    db_path, _, pub_path, ckpt_path = _build_sample_ledger(tmp_path)
    results = run_mutation_suite(db_path, pub_path, ckpt_path, per_category=30, seed=42)
    by_cat = {r.category: r for r in results}

    for cat, res in by_cat.items():
        if cat == "findings_edit_uncovered":
            assert res.detected == 0
        else:
            assert res.detected == 30, f"{cat}: detected {res.detected}/{res.total}"


def test_verify_reports_exact_differing_field_and_hashes(tmp_path: Path) -> None:
    db_path, _, pub_path, ckpt_path = _build_sample_ledger(tmp_path)
    conn = sqlite3.connect(db_path)
    conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update;")
    conn.execute("UPDATE events SET user = 'mallory' WHERE leaf_index = 2")
    conn.commit()
    conn.close()

    rep = verify_ledger(db_path, pub_path, pinned_sth_path=ckpt_path)
    assert rep.ok is False
    mismatch = next(f for f in rep.failures if f.kind == "event_column_mismatch")
    assert mismatch.leaf_index == 2
    assert "user: column='mallory' vs canonical='alice'" in mismatch.detail
    assert "expected_hash=" in mismatch.detail
    assert "column_hash=" in mismatch.detail


def test_mid_ingest_crash_rolls_back_atomically_and_durability_pragmas(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv_path, pub_path = generate_keypair(tmp_path / "keys")
    priv = load_private_key(priv_path)
    db_path = tmp_path / "crash.db"

    log1 = tmp_path / "auth1.log"
    log1.write_bytes(
        b"Jan 15 08:00:01 h1 sshd[1]: Failed password for alice from 1.2.3.4 port 22 ssh2\n"
    )
    ingest_parse_result(db_path, parse_syslog_file(log1, year=2026, tz="UTC"), priv)

    # Check durability PRAGMAs on writable connection
    rw_conn = connect_db(db_path)
    try:
        assert rw_conn.execute("PRAGMA synchronous;").fetchone()[0] == 2  # FULL
        if sys.platform == "darwin":
            assert rw_conn.execute("PRAGMA fullfsync;").fetchone()[0] == 1
    finally:
        rw_conn.close()

    # Simulate crash right as STH is signed (after leaves & merkle_nodes were inserted in tx)
    def _boom(*args: object, **kwargs: object) -> object:
        raise RuntimeError("simulated power loss during STH signing")

    monkeypatch.setattr(db_mod, "sign_sth", _boom)

    log2 = tmp_path / "auth2.log"
    log2.write_bytes(
        b"Jan 15 09:00:01 h1 useradd[9]: new user: name=evil, UID=1009\n"
    )
    with pytest.raises(RuntimeError, match="simulated power loss"):
        ingest_parse_result(db_path, parse_syslog_file(log2, year=2026, tz="UTC"), priv)

    # Verify zero partial rows from log2 survived rollback
    rep = verify_ledger(db_path, pub_path)
    assert rep.ok is True
    assert rep.tree_size == 2
    assert rep.sth_count == 1
