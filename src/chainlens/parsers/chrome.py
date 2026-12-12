"""Chrome History SQLite parser using WAL-safe snapshot/backup and WebKit UTC epoch."""

from __future__ import annotations

import shutil
import sqlite3
import tempfile
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from chainlens.crypto.canonical import canonical_json_str
from chainlens.models import EventLeaf, EvidenceSourceLeaf
from chainlens.parsers.base import (
    ParseResult,
    decode_raw_bytes,
    derive_evidence_id,
    format_utc_iso,
    sanitize_metadata_value,
    sha256_file,
    utc_now_iso,
)

WEBKIT_EPOCH = datetime(1601, 1, 1, tzinfo=UTC)

_TRANSITION_CORE_TYPES: dict[int, str] = {
    0: "link",
    1: "typed",
    2: "auto_bookmark",
    3: "auto_subframe",
    4: "manual_subframe",
    5: "generated",
    6: "auto_toplevel",
    7: "form_submit",
    8: "reload",
    9: "keyword",
    10: "keyword_generated",
}


def webkit_us_to_utc_iso(webkit_us: int) -> str:
    """Convert Chrome WebKit microseconds since 1601-01-01T00:00:00Z to UTC ISO-8601."""
    if webkit_us <= 0:
        raise ValueError(f"Invalid WebKit timestamp <= 0: {webkit_us}")
    dt = WEBKIT_EPOCH + timedelta(microseconds=webkit_us)
    return format_utc_iso(dt)


@contextmanager
def _open_chrome_snapshot(path: Path) -> Iterator[sqlite3.Connection]:
    """Snapshot Chrome History safely using SQLite backup() or full DB+WAL+SHM copy."""
    mem_conn = sqlite3.connect(":memory:")
    mem_conn.text_factory = bytes
    try:
        try:
            src_conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=1.0)
            try:
                src_conn.backup(mem_conn)
            finally:
                src_conn.close()
        except sqlite3.Error:
            with tempfile.TemporaryDirectory() as tmp_dir:
                tmp_path = Path(tmp_dir)
                copied_db = tmp_path / path.name
                shutil.copy2(path, copied_db)
                for suffix in ("-wal", "-shm", "-journal"):
                    sidecar = Path(f"{path}{suffix}")
                    if sidecar.exists():
                        shutil.copy2(sidecar, tmp_path / f"{path.name}{suffix}")
                snap_conn = sqlite3.connect(f"file:{copied_db}?mode=ro", uri=True)
                try:
                    snap_conn.backup(mem_conn)
                finally:
                    snap_conn.close()
        yield mem_conn
    finally:
        mem_conn.close()


def _decode_col(val: Any) -> tuple[str, str | None]:
    if val is None:
        return "", None
    if isinstance(val, bytes):
        enc, payload, err, display = decode_raw_bytes(val)
        return (payload if enc == "utf-8" else display), err
    return str(val), None


def parse_chrome_history(
    path: Path,
    *,
    host: str = "UNKNOWN",
    user: str | None = None,
) -> ParseResult:
    """Parse Chrome History SQLite (visits JOIN urls) into normalized EventLeaf records."""
    file_sha256, file_size = sha256_file(path)
    cli_params: dict[str, Any] = {"host": host, "user": user}
    evidence_id = derive_evidence_id(file_sha256, "chrome", cli_params)

    events: list[EventLeaf] = []
    skipped_offsets: list[int] = []

    with _open_chrome_snapshot(path) as conn:
        rows = conn.execute(
            """
            SELECT v.id, v.visit_time, v.transition, v.from_visit, u.url, u.title
            FROM visits v
            JOIN urls u ON v.url = u.id
            ORDER BY v.id ASC
            """
        ).fetchall()

        for row in rows:
            visit_id, visit_time, transition, from_visit, raw_url, raw_title = row
            if not isinstance(visit_time, int) or visit_time <= 0:
                skipped_offsets.append(int(visit_id) if isinstance(visit_id, int) else -1)
                continue

            url_str, url_err = _decode_col(raw_url)
            title_str, title_err = _decode_col(raw_title)
            decoding_error = url_err or title_err

            core_code = int(transition) & 0xFF if isinstance(transition, int) else 0
            trans_name = _TRANSITION_CORE_TYPES.get(core_code, f"unknown_{core_code}")

            ts_utc = webkit_us_to_utc_iso(visit_time)
            row_dict = {
                "from_visit": from_visit if isinstance(from_visit, int) else 0,
                "title": title_str,
                "transition": trans_name,
                "url": url_str,
                "visit_id": int(visit_id),
                "visit_time": str(visit_time),
            }
            raw_json = canonical_json_str(sanitize_metadata_value(row_dict))
            raw_encoding, raw_payload, enc_err, _ = decode_raw_bytes(raw_json.encode("utf-8"))
            if enc_err and not decoding_error:
                decoding_error = enc_err

            events.append(
                EventLeaf(
                    evidence_id=evidence_id,
                    source="chrome",
                    timestamp_utc=ts_utc,
                    timestamp_orig=str(visit_time),
                    tz_orig="UTC",
                    tz_confidence="utc_native",
                    host=host,
                    user=user,
                    user_sid=None,
                    event_type="web_visit",
                    event_id=f"visit:{trans_name}",
                    message=f"Visited {url_str}" + (f" ({title_str})" if title_str else ""),
                    metadata=sanitize_metadata_value(
                        {
                            "visit_id": int(visit_id),
                            "from_visit": int(from_visit) if isinstance(from_visit, int) else 0,
                            "transition": trans_name,
                            "url": url_str,
                            "title": title_str,
                        }
                    ),
                    raw_encoding=raw_encoding,
                    raw_payload=raw_payload,
                    decoding_error=decoding_error,
                )
            )

    source_leaf = EvidenceSourceLeaf(
        evidence_id=evidence_id,
        source="chrome",
        file_name=path.name,
        file_sha256=file_sha256,
        file_size=file_size,
        ingested_at_utc=utc_now_iso(),
        cli_params=cli_params,
        skipped_count=len(skipped_offsets),
        skipped_offsets=skipped_offsets,
        record_id_gaps=[],
    )
    return ParseResult(evidence_source=source_leaf, events=events)
