"""Randomized database mutation harness for empirically testing ChainLens verify()."""

from __future__ import annotations

import random
import shutil
import sqlite3
import tempfile
from dataclasses import dataclass
from pathlib import Path

from chainlens.storage.verify import verify_ledger

MUTATION_CATEGORIES: tuple[str, ...] = (
    "event_column_edit",
    "event_canonical_edit",
    "event_leaf_hash_edit",
    "evidence_source_edit",
    "row_delete",
    "row_insert",
    "row_swap_reorder",
    "tail_truncate_vs_pinned",
    "sth_root_edit",
    "sth_signature_edit",
    "merkle_node_cache_edit",
    "findings_edit_uncovered",
)


@dataclass(frozen=True)
class CategoryResult:
    """Detection rate for one mutation category."""

    category: str
    total: int
    detected: int

    @property
    def rate(self) -> float:
        return self.detected / self.total if self.total else 0.0


def _drop_append_only_triggers(conn: sqlite3.Connection) -> None:
    for tbl in ("ledger_leaves", "evidence_sources", "events", "sths"):
        conn.execute(f"DROP TRIGGER IF EXISTS trg_{tbl}_no_update;")
        conn.execute(f"DROP TRIGGER IF EXISTS trg_{tbl}_no_delete;")


def _apply_mutation(
    db_path: Path,
    category: str,
    rng: random.Random,
) -> None:
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys = OFF;")
    _drop_append_only_triggers(conn)
    try:
        event_indices = [
            int(r[0])
            for r in conn.execute("SELECT leaf_index FROM events ORDER BY leaf_index").fetchall()
        ]
        src_indices = [
            int(r[0])
            for r in conn.execute(
                "SELECT leaf_index FROM evidence_sources ORDER BY leaf_index"
            ).fetchall()
        ]
        if not event_indices or not src_indices:
            raise ValueError("Database needs at least one evidence_source and one event to mutate")

        target_ev = rng.choice(event_indices)
        target_src = rng.choice(src_indices)

        if category == "event_column_edit":
            col = rng.choice(["host", "message", "timestamp_utc", "event_type"])
            conn.execute(
                f"UPDATE events SET {col} = {col} || '_MUT' WHERE leaf_index = ?",
                (target_ev,),
            )
        elif category == "event_canonical_edit":
            conn.execute(
                "UPDATE ledger_leaves SET canonical_json = "
                "replace(canonical_json, '\"event\"', '\"mut\"') WHERE leaf_index = ?",
                (target_ev,),
            )
        elif category == "event_leaf_hash_edit":
            old_hex = str(
                conn.execute(
                    "SELECT leaf_hash FROM ledger_leaves WHERE leaf_index = ?", (target_ev,)
                ).fetchone()[0]
            )
            flipped = ("0" if old_hex[0] != "0" else "1") + old_hex[1:]
            conn.execute(
                "UPDATE ledger_leaves SET leaf_hash = ? WHERE leaf_index = ?",
                (flipped, target_ev),
            )
        elif category == "evidence_source_edit":
            col = rng.choice(["file_sha256", "file_name"])
            conn.execute(
                f"UPDATE evidence_sources SET {col} = {col} || '_X' WHERE leaf_index = ?",
                (target_src,),
            )
        elif category == "row_delete":
            conn.execute("DELETE FROM events WHERE leaf_index = ?", (target_ev,))
            conn.execute("DELETE FROM ledger_leaves WHERE leaf_index = ?", (target_ev,))
        elif category == "row_insert":
            max_idx = int(conn.execute("SELECT MAX(leaf_index) FROM ledger_leaves").fetchone()[0])
            new_idx = max_idx + 1
            sample_row = conn.execute(
                "SELECT * FROM events WHERE leaf_index = ?", (target_ev,)
            ).fetchone()
            sample_leaf = conn.execute(
                "SELECT canonical_json, leaf_hash FROM ledger_leaves WHERE leaf_index = ?",
                (target_ev,),
            ).fetchone()
            conn.execute(
                "INSERT INTO ledger_leaves (leaf_index, leaf_type, canonical_json, leaf_hash) "
                "VALUES (?, 'event', ?, ?)",
                (new_idx, sample_leaf[0], sample_leaf[1]),
            )
            conn.execute(
                "INSERT INTO events VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (new_idx, *sample_row[1:]),
            )
        elif category == "row_swap_reorder":
            if len(event_indices) < 2:
                raise ValueError("Need >= 2 events to swap")
            a, b = rng.sample(event_indices, 2)
            # Swap canonical_json and leaf_hash between a and b in ledger_leaves
            ra = conn.execute(
                "SELECT canonical_json, leaf_hash FROM ledger_leaves WHERE leaf_index = ?", (a,)
            ).fetchone()
            rb = conn.execute(
                "SELECT canonical_json, leaf_hash FROM ledger_leaves WHERE leaf_index = ?", (b,)
            ).fetchone()
            conn.execute(
                "UPDATE ledger_leaves SET canonical_json = ?, leaf_hash = ? WHERE leaf_index = ?",
                (rb[0], rb[1], a),
            )
            conn.execute(
                "UPDATE ledger_leaves SET canonical_json = ?, leaf_hash = ? WHERE leaf_index = ?",
                (ra[0], ra[1], b),
            )
        elif category == "tail_truncate_vs_pinned":
            max_idx = int(conn.execute("SELECT MAX(leaf_index) FROM ledger_leaves").fetchone()[0])
            conn.execute("DELETE FROM events WHERE leaf_index = ?", (max_idx,))
            conn.execute("DELETE FROM evidence_sources WHERE leaf_index = ?", (max_idx,))
            conn.execute("DELETE FROM ledger_leaves WHERE leaf_index = ?", (max_idx,))
        elif category == "sth_root_edit":
            sth_id = int(conn.execute("SELECT MAX(sth_id) FROM sths").fetchone()[0])
            old_root = str(
                conn.execute("SELECT root_hash FROM sths WHERE sth_id = ?", (sth_id,)).fetchone()[0]
            )
            flipped = ("f" if old_root[0] != "f" else "0") + old_root[1:]
            conn.execute("UPDATE sths SET root_hash = ? WHERE sth_id = ?", (flipped, sth_id))
        elif category == "sth_signature_edit":
            sth_id = int(conn.execute("SELECT MAX(sth_id) FROM sths").fetchone()[0])
            sig_row = conn.execute(
                "SELECT signature_hex FROM sths WHERE sth_id = ?", (sth_id,)
            ).fetchone()
            old_sig = str(sig_row[0])
            flipped = ("a" if old_sig[0] != "a" else "b") + old_sig[1:]
            conn.execute("UPDATE sths SET signature_hex = ? WHERE sth_id = ?", (flipped, sth_id))
        elif category == "merkle_node_cache_edit":
            node = conn.execute(
                "SELECT level, node_index, node_hash FROM merkle_nodes LIMIT 1"
            ).fetchone()
            if node is not None:
                lvl, nidx, old_h = int(node[0]), int(node[1]), str(node[2])
                flipped = ("9" if old_h[0] != "9" else "8") + old_h[1:]
                conn.execute(
                    "UPDATE merkle_nodes SET node_hash = ? WHERE level = ? AND node_index = ?",
                    (flipped, lvl, nidx),
                )
        elif category == "findings_edit_uncovered":
            f_row = conn.execute("SELECT finding_id FROM findings LIMIT 1").fetchone()
            if f_row is None:
                conn.execute(
                    "INSERT INTO findings (rule_id, mitre_id, title, severity, experimental, "
                    "leaf_indices_json, timestamp_utc, host, user, summary, details_json) "
                    "VALUES ('CL-999', 'T0000', 'Injected', 'low', 0, '[]', "
                    "'2026-01-01T00:00:00.000000Z', 'h', NULL, 'tampered', '{}')"
                )
            else:
                conn.execute(
                    "UPDATE findings SET summary = summary || '_MUT' WHERE finding_id = ?",
                    (int(f_row[0]),),
                )
        else:
            raise ValueError(f"Unknown mutation category: {category}")
        conn.commit()
    finally:
        conn.close()


def run_mutation_suite(
    clean_db_path: Path,
    pubkey_path: Path,
    pinned_sth_path: Path,
    *,
    per_category: int = 30,
    seed: int = 20261211,
) -> list[CategoryResult]:
    """Run per_category * len(MUTATION_CATEGORIES) randomized mutations and report detection."""
    rng = random.Random(seed)
    results: list[CategoryResult] = []

    with tempfile.TemporaryDirectory() as tmp_dir:
        tmp_root = Path(tmp_dir)
        for cat in MUTATION_CATEGORIES:
            detected = 0
            for trial in range(per_category):
                mutated_db = tmp_root / f"{cat}_{trial}.db"
                shutil.copy2(clean_db_path, mutated_db)
                _apply_mutation(mutated_db, cat, rng)
                report = verify_ledger(
                    mutated_db,
                    pubkey_path,
                    pinned_sth_path=pinned_sth_path,
                )
                if not report.ok:
                    detected += 1
            results.append(CategoryResult(category=cat, total=per_category, detected=detected))

    return results


def main() -> None:
    """Run the 360-mutation suite on a freshly generated multi-source ledger."""
    from chainlens.crypto.keys import generate_keypair, load_private_key
    from chainlens.models import Finding
    from chainlens.parsers.syslog import parse_syslog_file
    from chainlens.storage.db import ingest_parse_result, save_findings
    from chainlens.storage.verify import export_checkpoint

    with tempfile.TemporaryDirectory() as tmp_dir:
        root = Path(tmp_dir)
        priv_path, pub_path = generate_keypair(root / "keys")
        priv = load_private_key(priv_path)
        db_path = root / "case.db"

        log1 = root / "auth1.log"
        log1.write_bytes(
            b"Jun  1 08:00:01 h1 sshd[1]: Failed password for alice from 1.2.3.4 port 22 ssh2\n"
            b"Jun  1 08:00:02 h1 sshd[2]: Accepted password for alice from 1.2.3.4 port 22 ssh2\n"
        )
        ingest_parse_result(db_path, parse_syslog_file(log1, year=2026, tz="UTC"), priv)
        ckpt_path = root / "checkpoint.sth.json"
        export_checkpoint(db_path, ckpt_path)

        log2 = root / "auth2.log"
        log2.write_bytes(
            b"Jun  1 09:00:01 h1 useradd[9]: new user: name=bob, UID=1002\n"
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
                    leaf_indices=[5],
                    timestamp_utc="2026-06-01T09:00:01.000000Z",
                    host="h1",
                    user="bob",
                    summary="Created bob",
                    details={},
                )
            ],
        )

        results = run_mutation_suite(db_path, pub_path, ckpt_path, per_category=30, seed=20261211)
        print("| Mutation Category | Detected | Total | Detection Rate |")
        print("| :--- | ---: | ---: | ---: |")
        for r in results:
            print(f"| {r.category} | {r.detected} | {r.total} | {r.rate:.0%} |")


if __name__ == "__main__":
    main()
