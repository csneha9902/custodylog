"""Reproducible tamper demonstration for ChainLens.

Demonstrates:
1. Clean multi-source ingestion (syslog + Chrome SQLite + optional EVTX) and STH pinning.
2. Why SQLite triggers only stop accidental bugs: bypassing triggers via raw SQL to edit
   one event at leaf_index=2 -> verify() reports exact leaf_index=2 and mismatch.
3. Deleting/reordering leaves and even re-signing with a stolen key -> verify --pinned-sth
   detects history tampering via RFC 6962 consistency proof failure.
"""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from chainlens.crypto.keys import generate_keypair, load_private_key
from chainlens.crypto.merkle import verify_consistency
from chainlens.parsers.chrome import WEBKIT_EPOCH, parse_chrome_history
from chainlens.parsers.syslog import parse_syslog_file
from chainlens.storage.db import ingest_parse_result
from chainlens.storage.verify import export_checkpoint, prove_tree_consistency, verify_ledger


def _create_mini_chrome_db(path: Path) -> None:
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    conn.execute(
        "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, "
        "from_visit INTEGER, transition INTEGER)"
    )
    delta = datetime(2026, 6, 1, 10, 5, 0, tzinfo=UTC) - WEBKIT_EPOCH
    ts_us = (delta.days * 86400 + delta.seconds) * 1_000_000
    conn.execute("INSERT INTO urls VALUES (1, 'https://intranet.corp/login', 'Login')")
    conn.execute("INSERT INTO visits VALUES (1, 1, ?, 0, 1)", (ts_us,))
    conn.commit()
    conn.close()


def main() -> None:
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        priv_path, pub_path = generate_keypair(root / "keys")
        priv = load_private_key(priv_path)

        auth1 = root / "auth_part1.log"
        auth1.write_bytes(
            b"Jun  1 10:00:01 srv01 sshd[10]: "
            b"Failed password for alice from 10.0.0.5 port 22 ssh2\n"
            b"Jun  1 10:00:02 srv01 sshd[11]: "
            b"Accepted password for alice from 10.0.0.5 port 22 ssh2\n"
        )
        chrome_db = root / "History"
        _create_mini_chrome_db(chrome_db)

        db_path = root / "case.db"
        ingest_parse_result(db_path, parse_syslog_file(auth1, year=2026, tz="UTC"), priv)
        ckpt_1 = root / "checkpoint_1.sth.json"
        sth_1 = export_checkpoint(db_path, ckpt_1)
        ingest_parse_result(
            db_path,
            parse_chrome_history(chrome_db, host="laptop-01", user="alice"),
            priv,
        )

        clean_report = verify_ledger(db_path, pub_path, pinned_sth_path=ckpt_1)
        print(
            f"[1] Clean ledger verify: ok={clean_report.ok}, "
            f"tree_size={clean_report.tree_size}, root={clean_report.root_hash[:16]}..."
        )

        # Demo A: Single-event modification at leaf_index=2 (bypassing SQLite triggers)
        tamper_a = root / "tamper_a.db"
        shutil.copy2(db_path, tamper_a)
        conn = sqlite3.connect(tamper_a)
        conn.execute("DROP TRIGGER IF EXISTS trg_events_no_update;")
        conn.execute("UPDATE events SET user = 'mallory' WHERE leaf_index = 2")
        conn.commit()
        conn.close()

        rep_a = verify_ledger(tamper_a, pub_path, pinned_sth_path=ckpt_1)
        print(f"[2] Demo A (edit leaf_index=2): ok={rep_a.ok}")
        for f in rep_a.failures:
            print(f"    -> [{f.kind}] leaf_index={f.leaf_index}: {f.detail}")

        # Demo B: Reorder / delete in prefix + re-sign with stolen key -> consistency proof fails
        tamper_b = root / "tamper_b.db"
        auth1_swapped = root / "auth_part1_swapped.log"
        auth1_swapped.write_bytes(
            b"Jun  1 10:00:02 srv01 sshd[11]: "
            b"Accepted password for alice from 10.0.0.5 port 22 ssh2\n"
        )
        ingest_parse_result(tamper_b, parse_syslog_file(auth1_swapped, year=2026, tz="UTC"), priv)
        ingest_parse_result(
            tamper_b,
            parse_chrome_history(chrome_db, host="laptop-01", user="alice"),
            priv,
        )

        rep_b_unpinned = verify_ledger(tamper_b, pub_path)
        rep_b_pinned = verify_ledger(tamper_b, pub_path, pinned_sth_path=ckpt_1)
        cons = prove_tree_consistency(tamper_b, sth_1.payload.tree_size)
        cons_ok = verify_consistency(
            sth_1.payload.tree_size,
            int(cons["new_size"]),
            bytes.fromhex(sth_1.payload.root_hash),
            bytes.fromhex(str(cons["new_root"])),
            [bytes.fromhex(p) for p in cons["consistency_path"]],
        )
        print(
            f"[3] Demo B (deleted/reordered prefix + re-signed): "
            f"unpinned_ok={rep_b_unpinned.ok}, pinned_ok={rep_b_pinned.ok}, "
            f"consistency_proof_ok={cons_ok}"
        )
        for f in rep_b_pinned.failures:
            print(f"    -> [{f.kind}] leaf_index={f.leaf_index}: {f.detail}")


if __name__ == "__main__":
    main()
