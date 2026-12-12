"""CSV timeline exporter with verification status header metadata."""

from __future__ import annotations

import csv
from pathlib import Path

from chainlens.storage.db import connect_db
from chainlens.storage.verify import VerificationReport


def export_csv(
    db_path: Path,
    out_path: Path,
    verification: VerificationReport,
) -> Path:
    """Export normalized timeline events to CSV with ledger proof status header comments."""
    out_path.parent.mkdir(parents=True, exist_ok=True)
    conn = connect_db(db_path, readonly=True)
    try:
        rows = conn.execute(
            """
            SELECT e.leaf_index, l.leaf_hash, e.evidence_id, e.timestamp_utc,
                   e.timestamp_orig, e.tz_orig, e.tz_confidence, e.source,
                   e.host, e.user, e.user_sid, e.event_type, e.event_id,
                   e.message, e.raw_encoding, e.decoding_error
            FROM events e
            JOIN ledger_leaves l ON e.leaf_index = l.leaf_index
            ORDER BY e.timestamp_utc ASC, e.leaf_index ASC
            """
        ).fetchall()

        with out_path.open("w", encoding="utf-8", newline="") as fh:
            status = "VERIFIED" if verification.ok else "TAMPERED"
            fh.write(f"# chainlens_verify_status={status}\n")
            fh.write(f"# tree_size={verification.tree_size}\n")
            fh.write(f"# root_hash={verification.root_hash}\n")
            fh.write(f"# pinned_sth_checked={verification.pinned_sth_checked}\n")

            writer = csv.writer(fh)
            headers = [
                "leaf_index",
                "leaf_hash",
                "evidence_id",
                "timestamp_utc",
                "timestamp_orig",
                "tz_orig",
                "tz_confidence",
                "source",
                "host",
                "user",
                "user_sid",
                "event_type",
                "event_id",
                "message",
                "raw_encoding",
                "decoding_error",
            ]
            writer.writerow(headers)
            for row in rows:
                writer.writerow([row[h] for h in headers])
    finally:
        conn.close()
    return out_path
