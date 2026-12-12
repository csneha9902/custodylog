"""SQLite (>=3.37 STRICT) append-only ledger storage with single-transaction atomic ingest."""

from __future__ import annotations

import json
import sqlite3
import sys
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chainlens.crypto.canonical import canonical_json_str
from chainlens.crypto.keys import sign_sth
from chainlens.crypto.merkle import compute_root, hash_children, hash_leaf
from chainlens.models import Finding, SignedTreeHead, STHPayload
from chainlens.parsers.base import ParseResult, utc_now_iso

MIN_SQLITE_VERSION = (3, 37, 0)

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS ledger_leaves (
    leaf_index INTEGER PRIMARY KEY,
    leaf_type TEXT NOT NULL CHECK (leaf_type IN ('evidence_source', 'event')),
    canonical_json TEXT NOT NULL,
    leaf_hash TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS evidence_sources (
    leaf_index INTEGER PRIMARY KEY REFERENCES ledger_leaves(leaf_index),
    evidence_id TEXT NOT NULL UNIQUE,
    source TEXT NOT NULL,
    file_name TEXT NOT NULL,
    file_sha256 TEXT NOT NULL,
    file_size INTEGER NOT NULL,
    ingested_at_utc TEXT NOT NULL,
    cli_params_json TEXT NOT NULL,
    skipped_count INTEGER NOT NULL,
    skipped_offsets_json TEXT NOT NULL,
    record_id_gaps_json TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS events (
    leaf_index INTEGER PRIMARY KEY REFERENCES ledger_leaves(leaf_index),
    evidence_id TEXT NOT NULL REFERENCES evidence_sources(evidence_id),
    source TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    timestamp_orig TEXT NOT NULL,
    tz_orig TEXT NOT NULL,
    tz_confidence TEXT NOT NULL,
    host TEXT NOT NULL,
    user TEXT,
    user_sid TEXT,
    event_type TEXT NOT NULL,
    event_id TEXT,
    message TEXT NOT NULL,
    metadata_json TEXT NOT NULL,
    raw_encoding TEXT NOT NULL,
    raw_payload TEXT NOT NULL,
    decoding_error TEXT
) STRICT;

CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp_utc);
CREATE INDEX IF NOT EXISTS idx_events_id ON events(event_id);
CREATE INDEX IF NOT EXISTS idx_events_user ON events(user);
CREATE INDEX IF NOT EXISTS idx_events_source ON events(source);

CREATE TABLE IF NOT EXISTS merkle_nodes (
    level INTEGER NOT NULL,
    node_index INTEGER NOT NULL,
    node_hash TEXT NOT NULL,
    PRIMARY KEY (level, node_index)
) STRICT;

CREATE TABLE IF NOT EXISTS sths (
    sth_id INTEGER PRIMARY KEY AUTOINCREMENT,
    canon_version INTEGER NOT NULL,
    tree_size INTEGER NOT NULL,
    root_hash TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    prev_sth_hash TEXT,
    sth_hash TEXT NOT NULL UNIQUE,
    signature_hex TEXT NOT NULL,
    public_key_hex TEXT NOT NULL
) STRICT;

CREATE TABLE IF NOT EXISTS findings (
    finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
    rule_id TEXT NOT NULL,
    mitre_id TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    experimental INTEGER NOT NULL,
    leaf_indices_json TEXT NOT NULL,
    timestamp_utc TEXT NOT NULL,
    host TEXT NOT NULL,
    user TEXT,
    summary TEXT NOT NULL,
    details_json TEXT NOT NULL
) STRICT;

CREATE TRIGGER IF NOT EXISTS trg_ledger_leaves_no_update
BEFORE UPDATE ON ledger_leaves
BEGIN
    SELECT RAISE(ABORT, 'chainlens ledger_leaves is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_ledger_leaves_no_delete
BEFORE DELETE ON ledger_leaves
BEGIN
    SELECT RAISE(ABORT, 'chainlens ledger_leaves is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_evidence_sources_no_update
BEFORE UPDATE ON evidence_sources
BEGIN
    SELECT RAISE(ABORT, 'chainlens evidence_sources is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_evidence_sources_no_delete
BEFORE DELETE ON evidence_sources
BEGIN
    SELECT RAISE(ABORT, 'chainlens evidence_sources is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_events_no_update
BEFORE UPDATE ON events
BEGIN
    SELECT RAISE(ABORT, 'chainlens events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_events_no_delete
BEFORE DELETE ON events
BEGIN
    SELECT RAISE(ABORT, 'chainlens events is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_sths_no_update
BEFORE UPDATE ON sths
BEGIN
    SELECT RAISE(ABORT, 'chainlens sths is append-only');
END;

CREATE TRIGGER IF NOT EXISTS trg_sths_no_delete
BEFORE DELETE ON sths
BEGIN
    SELECT RAISE(ABORT, 'chainlens sths is append-only');
END;
"""


def check_sqlite_version() -> None:
    """Fail fast if SQLite does not support STRICT tables (< 3.37.0)."""
    if sqlite3.sqlite_version_info < MIN_SQLITE_VERSION:
        raise RuntimeError(
            f"SQLite >= 3.37.0 required for STRICT tables; found {sqlite3.sqlite_version}"
        )


def connect_db(db_path: Path, *, readonly: bool = False) -> sqlite3.Connection:
    """Open a SQLite connection with STRICT support verified and foreign keys enabled."""
    check_sqlite_version()
    if readonly:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
    else:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(db_path)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    if not readonly:
        conn.execute("PRAGMA synchronous = FULL;")
        if sys.platform == "darwin":
            # Force F_FULLFSYNC on macOS APFS/HFS+ so commits flush to physical media
            conn.execute("PRAGMA fullfsync = ON;")
    return conn


def init_db(db_path: Path) -> None:
    """Create ChainLens SQLite schema if not already initialized."""
    conn = connect_db(db_path)
    try:
        conn.executescript(_SCHEMA_SQL)
        conn.commit()
    finally:
        conn.close()


def compute_complete_subtree_nodes(leaf_hashes: list[bytes]) -> list[tuple[int, int, str]]:
    """Compute complete power-of-two internal nodes (level >= 1) for merkle_nodes cache."""
    nodes: list[tuple[int, int, str]] = []
    current = leaf_hashes
    level = 1
    while len(current) >= 2:
        next_level: list[bytes] = []
        for idx in range(0, len(current) - 1, 2):
            h = hash_children(current[idx], current[idx + 1])
            nodes.append((level, idx // 2, h.hex()))
            next_level.append(h)
        current = next_level
        level += 1
    return nodes


def ingest_parse_result(
    db_path: Path,
    parse_result: ParseResult,
    private_key: Ed25519PrivateKey,
) -> SignedTreeHead:
    """Atomically ingest an EvidenceSourceLeaf + EventLeaves and append a new STH."""
    init_db(db_path)
    conn = connect_db(db_path)
    conn.isolation_level = None
    try:
        conn.execute("BEGIN IMMEDIATE;")

        existing = conn.execute(
            "SELECT 1 FROM evidence_sources WHERE evidence_id = ?",
            (parse_result.evidence_source.evidence_id,),
        ).fetchone()
        if existing is not None:
            raise ValueError(
                f"Evidence {parse_result.evidence_source.evidence_id} already ingested "
                f"({parse_result.evidence_source.file_name})"
            )

        existing_rows = conn.execute(
            "SELECT leaf_hash FROM ledger_leaves ORDER BY leaf_index ASC"
        ).fetchall()
        leaf_hashes = [bytes.fromhex(r["leaf_hash"]) for r in existing_rows]
        next_index = len(leaf_hashes)

        prev_sth_row = conn.execute(
            "SELECT sth_hash FROM sths ORDER BY sth_id DESC LIMIT 1"
        ).fetchone()
        prev_sth_hash = str(prev_sth_row["sth_hash"]) if prev_sth_row is not None else None

        # 1. Insert evidence_source leaf + row
        src = parse_result.evidence_source
        src_canon = src.canonical_str()
        src_hash = hash_leaf(src_canon.encode("utf-8"))
        conn.execute(
            "INSERT INTO ledger_leaves (leaf_index, leaf_type, canonical_json, leaf_hash) "
            "VALUES (?, 'evidence_source', ?, ?)",
            (next_index, src_canon, src_hash.hex()),
        )
        conn.execute(
            """
            INSERT INTO evidence_sources (
                leaf_index, evidence_id, source, file_name, file_sha256, file_size,
                ingested_at_utc, cli_params_json, skipped_count, skipped_offsets_json,
                record_id_gaps_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                next_index,
                src.evidence_id,
                src.source,
                src.file_name,
                src.file_sha256,
                src.file_size,
                src.ingested_at_utc,
                canonical_json_str(src.cli_params),
                src.skipped_count,
                json.dumps(src.skipped_offsets, separators=(",", ":")),
                json.dumps(
                    [g.model_dump(mode="python") for g in src.record_id_gaps],
                    sort_keys=True,
                    separators=(",", ":"),
                ),
            ),
        )
        leaf_hashes.append(src_hash)
        next_index += 1

        # 2. Insert event leaves + rows
        for ev in parse_result.events:
            ev_canon = ev.canonical_str()
            ev_hash = hash_leaf(ev_canon.encode("utf-8"))
            conn.execute(
                "INSERT INTO ledger_leaves (leaf_index, leaf_type, canonical_json, leaf_hash) "
                "VALUES (?, 'event', ?, ?)",
                (next_index, ev_canon, ev_hash.hex()),
            )
            conn.execute(
                """
                INSERT INTO events (
                    leaf_index, evidence_id, source, timestamp_utc, timestamp_orig,
                    tz_orig, tz_confidence, host, user, user_sid, event_type, event_id,
                    message, metadata_json, raw_encoding, raw_payload, decoding_error
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    next_index,
                    ev.evidence_id,
                    ev.source,
                    ev.timestamp_utc,
                    ev.timestamp_orig,
                    ev.tz_orig,
                    ev.tz_confidence,
                    ev.host,
                    ev.user,
                    ev.user_sid,
                    ev.event_type,
                    ev.event_id,
                    ev.message,
                    canonical_json_str(ev.metadata),
                    ev.raw_encoding,
                    ev.raw_payload,
                    ev.decoding_error,
                ),
            )
            leaf_hashes.append(ev_hash)
            next_index += 1

        # 3. Update merkle_nodes cache
        for level, node_index, node_hash_hex in compute_complete_subtree_nodes(leaf_hashes):
            conn.execute(
                "INSERT OR IGNORE INTO merkle_nodes (level, node_index, node_hash) "
                "VALUES (?, ?, ?)",
                (level, node_index, node_hash_hex),
            )

        # 4. Sign & append STH
        root_hex = compute_root(leaf_hashes).hex()
        payload = STHPayload(
            tree_size=len(leaf_hashes),
            root_hash=root_hex,
            timestamp_utc=utc_now_iso(),
            prev_sth_hash=prev_sth_hash,
        )
        sth = sign_sth(payload, private_key)
        conn.execute(
            """
            INSERT INTO sths (
                canon_version, tree_size, root_hash, timestamp_utc, prev_sth_hash,
                sth_hash, signature_hex, public_key_hex
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                sth.payload.canon_version,
                sth.payload.tree_size,
                sth.payload.root_hash,
                sth.payload.timestamp_utc,
                sth.payload.prev_sth_hash,
                sth.sth_hash,
                sth.signature_hex,
                sth.public_key_hex,
            ),
        )

        conn.execute("COMMIT;")
        return sth
    except Exception:
        conn.execute("ROLLBACK;")
        raise
    finally:
        conn.close()


def save_findings(db_path: Path, findings: list[Finding]) -> None:
    """Replace cached findings table (explicitly outside Merkle tree coverage)."""
    conn = connect_db(db_path)
    try:
        conn.execute("DELETE FROM findings;")
        for f in findings:
            conn.execute(
                """
                INSERT INTO findings (
                    rule_id, mitre_id, title, severity, experimental,
                    leaf_indices_json, timestamp_utc, host, user, summary, details_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    f.rule_id,
                    f.mitre_id,
                    f.title,
                    f.severity,
                    1 if f.experimental else 0,
                    json.dumps(f.leaf_indices, separators=(",", ":")),
                    f.timestamp_utc,
                    f.host,
                    f.user,
                    f.summary,
                    canonical_json_str(f.details),
                ),
            )
        conn.commit()
    finally:
        conn.close()


def load_events_with_indices(db_path: Path) -> list[tuple[int, dict[str, Any]]]:
    """Load all events in ingestion order as (leaf_index, row_dict)."""
    conn = connect_db(db_path, readonly=True)
    try:
        rows = conn.execute("SELECT * FROM events ORDER BY leaf_index ASC").fetchall()
        result: list[tuple[int, dict[str, Any]]] = []
        for r in rows:
            d = dict(r)
            d["metadata"] = json.loads(d.pop("metadata_json"))
            result.append((int(d["leaf_index"]), d))
        return result
    finally:
        conn.close()
