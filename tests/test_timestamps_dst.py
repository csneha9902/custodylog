"""Timestamp conversion, DST fall-back fold, year rollover, and WebKit epoch tests."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from chainlens.parsers.chrome import WEBKIT_EPOCH, webkit_us_to_utc_iso
from chainlens.parsers.evtx import parse_evtx_timestamp
from chainlens.parsers.syslog import parse_syslog_file


def test_evtx_timestamp_seven_digits_and_space_separator() -> None:
    assert parse_evtx_timestamp("2026-03-01T14:22:03.1234567Z") == "2026-03-01T14:22:03.123456Z"
    assert parse_evtx_timestamp("2026-03-01 14:22:03.5Z") == "2026-03-01T14:22:03.500000Z"
    assert parse_evtx_timestamp("2026-03-01T14:22:03+02:00") == "2026-03-01T12:22:03.000000Z"


def test_chrome_webkit_epoch_conversion() -> None:
    dt = datetime(2026, 1, 15, 10, 0, 2, 123456, tzinfo=UTC)
    webkit_us = int((dt - WEBKIT_EPOCH).total_seconds() * 1_000_000)
    # Use integer arithmetic to avoid float drift
    delta = dt - WEBKIT_EPOCH
    exact_us = (delta.days * 86400 + delta.seconds) * 1_000_000 + delta.microseconds
    assert abs(webkit_us - exact_us) <= 10
    assert webkit_us_to_utc_iso(exact_us) == "2026-01-15T10:00:02.123456Z"


def test_syslog_dec_to_jan_year_rollover(tmp_path: Path) -> None:
    log = tmp_path / "auth.log"
    log.write_bytes(
        b"Dec 31 23:59:50 host1 sshd[10]: Accepted publickey for alice from 10.0.0.1 port 22 ssh2\n"
        b"Jan  1 00:00:05 host1 sshd[11]: Failed password for bob from 10.0.0.2 port 22 ssh2\n"
    )
    res = parse_syslog_file(log, year=2025, tz="UTC")
    assert len(res.events) == 2
    assert res.events[0].timestamp_utc == "2025-12-31T23:59:50.000000Z"
    assert res.events[1].timestamp_utc == "2026-01-01T00:00:05.000000Z"


def test_syslog_dst_fallback_fold_handling(tmp_path: Path) -> None:
    # America/New_York DST ends 2026-11-01 at 02:00 EDT -> 01:00 EST.
    # 01:30 occurs twice: first at 05:30Z (EDT, fold=0), second at 06:30Z (EST, fold=1).
    log = tmp_path / "auth_dst.log"
    log.write_bytes(
        b"Nov  1 01:15:00 host1 sshd[1]: Accepted publickey for alice from 10.0.0.1 port 22 ssh2\n"
        b"Nov  1 01:45:00 host1 sshd[2]: Failed password for bob from 10.0.0.2 port 22 ssh2\n"
        b"Nov  1 01:30:00 host1 sshd[3]: Failed password for bob from 10.0.0.2 port 22 ssh2\n"
    )
    res = parse_syslog_file(log, year=2026, tz="America/New_York")
    assert [e.timestamp_utc for e in res.events] == [
        "2026-11-01T05:15:00.000000Z",
        "2026-11-01T05:45:00.000000Z",
        "2026-11-01T06:30:00.000000Z",
    ]
    assert all(e.tz_confidence == "dst_fold_inferred" for e in res.events)
    assert res.events[2].metadata["dst_ambiguous"] is True
