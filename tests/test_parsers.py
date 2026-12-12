"""Behavior and failure-mode tests for EVTX, syslog, and Chrome History parsers."""

from __future__ import annotations

import base64
import binascii
import sqlite3
import struct
from datetime import UTC, datetime
from pathlib import Path

import pytest

from chainlens.parsers.chrome import WEBKIT_EPOCH, parse_chrome_history
from chainlens.parsers.evtx import detect_record_id_gaps, parse_evtx_file, parse_evtx_xml_record
from chainlens.parsers.syslog import parse_syslog_file


def _evtx_xml(
    *,
    event_id: str,
    record_id: int,
    sid: str,
    data: dict[str, str],
) -> bytes:
    data_xml = "".join(f'<Data Name="{k}">{v}</Data>' for k, v in data.items())
    xml = (
        '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">'
        "<System>"
        f"<EventID>{event_id}</EventID>"
        f"<EventRecordID>{record_id}</EventRecordID>"
        '<TimeCreated SystemTime="2026-02-01T12:00:00.1234567Z"/>'
        "<Channel>Security</Channel>"
        "<Computer>WIN-SRV01</Computer>"
        f'<Security UserID="{sid}"/>'
        "</System>"
        f"<EventData>{data_xml}</EventData>"
        "</Event>"
    )
    return xml.encode("utf-8")


def test_evtx_sid_vs_per_event_username_and_gap_detection() -> None:
    leaf_4625, ch1, rid1 = parse_evtx_xml_record(
        _evtx_xml(
            event_id="4625",
            record_id=100,
            sid="S-1-5-18",
            data={
                "TargetUserName": "jdoe",
                "TargetDomainName": "CORP",
                "SubjectUserName": "WIN-SRV01$",
                "IpAddress": "192.168.1.50",
            },
        ),
        evidence_id="ev-test",
    )
    assert leaf_4625.user == "CORP\\jdoe"
    assert leaf_4625.user_sid == "S-1-5-18"
    assert leaf_4625.event_type == "auth_failure"
    assert ch1 == "Security"
    assert rid1 == 100

    leaf_4672, _, rid2 = parse_evtx_xml_record(
        _evtx_xml(
            event_id="4672",
            record_id=104,
            sid="S-1-5-21-999",
            data={
                "SubjectUserName": "admin",
                "SubjectDomainName": "CORP",
                "SubjectLogonId": "0x3e7",
            },
        ),
        evidence_id="ev-test",
    )
    assert leaf_4672.user == "CORP\\admin"
    assert leaf_4672.user_sid == "S-1-5-21-999"
    assert rid2 == 104

    gaps = detect_record_id_gaps({"Security": [100, 104, 105]})
    assert len(gaps) == 1
    assert gaps[0].expected_start == 101
    assert gaps[0].actual_next == 104
    assert gaps[0].missing_count == 3


def test_syslog_preserves_invalid_utf8_and_tracks_skipped_lines(tmp_path: Path) -> None:
    log = tmp_path / "syslog"
    bad_line = b"Jan 15 08:00:01 gw01 kernel: usb device \xff\xfe bad bytes\n"
    malformed = b"NOT_A_VALID_SYSLOG_LINE\n"
    good_line = (
        b"Jan 15 08:00:02 gw01 sudo: alice : TTY=pts/0 ; PWD=/ ; "
        b"USER=root ; COMMAND=/bin/id\n"
    )
    log.write_bytes(bad_line + malformed + good_line)

    res = parse_syslog_file(log, year=2026, tz="UTC")
    assert res.evidence_source.skipped_count == 1
    assert res.evidence_source.skipped_offsets == [len(bad_line)]
    assert len(res.events) == 2

    ev_bad = res.events[0]
    assert ev_bad.raw_encoding == "base64"
    assert base64.b64decode(ev_bad.raw_payload) == bad_line.rstrip(b"\n")
    assert ev_bad.decoding_error is not None and "UnicodeDecodeError" in ev_bad.decoding_error

    ev_sudo = res.events[1]
    assert ev_sudo.event_type == "sudo_exec"
    assert ev_sudo.user == "alice"
    assert ev_sudo.metadata["target_user"] == "root"


def test_chrome_wal_mode_snapshot_and_sentinel_skip(tmp_path: Path) -> None:
    db_path = tmp_path / "History"
    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("CREATE TABLE urls (id INTEGER PRIMARY KEY, url TEXT, title TEXT)")
    conn.execute(
        "CREATE TABLE visits (id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER, "
        "from_visit INTEGER, transition INTEGER)"
    )
    delta = datetime(2026, 5, 1, 9, 30, 0, tzinfo=UTC) - WEBKIT_EPOCH
    valid_us = (delta.days * 86400 + delta.seconds) * 1_000_000

    conn.execute("INSERT INTO urls VALUES (1, 'https://example.org', 'Example')")
    conn.execute("INSERT INTO visits VALUES (1, 1, ?, 0, 1)", (valid_us,))
    conn.execute("INSERT INTO visits VALUES (2, 1, 0, 0, 0)")  # sentinel timestamp 0 -> skipped
    conn.commit()

    # Keep WAL connection open while parsing to simulate live Chrome DB
    try:
        res = parse_chrome_history(db_path, host="laptop-1", user="sneha")
    finally:
        conn.close()

    assert res.evidence_source.skipped_count == 1
    assert res.evidence_source.skipped_offsets == [2]
    assert len(res.events) == 1
    assert res.events[0].event_id == "visit:typed"
    assert res.events[0].timestamp_utc == "2026-05-01T09:30:00.000000Z"
    assert res.events[0].metadata["url"] == "https://example.org"


def _synthetic_evtx_header(*, chunk_count: int = 1) -> bytes:
    buf = bytearray(4096)
    buf[0:8] = b"ElfFile\x00"
    struct.pack_into("<IHHHH", buf, 32, 0x80, 1, 3, 0x1000, chunk_count)
    crc = binascii.crc32(buf[:0x78]) & 0xFFFFFFFF
    struct.pack_into("<I", buf, 0x7C, crc)
    return bytes(buf)


def test_evtx_binary_invalid_header_truncated_and_corrupt_chunk(tmp_path: Path) -> None:
    # 1. File shorter than 4096-byte header fails loudly
    too_short = tmp_path / "short.evtx"
    too_short.write_bytes(b"ElfFile\x00" + b"\x00" * 100)
    with pytest.raises(ValueError, match="truncated below 4096"):
        parse_evtx_file(too_short)

    # 2. Valid header + truncated trailing chunk records skipped offset 4096
    truncated = tmp_path / "truncated_chunk.evtx"
    truncated.write_bytes(_synthetic_evtx_header(chunk_count=1) + b"ElfChnk\x00" + b"\x00" * 248)
    res_trunc = parse_evtx_file(truncated)
    assert res_trunc.evidence_source.skipped_count == 1
    assert res_trunc.evidence_source.skipped_offsets == [4096]

    # 3. Valid header + full 64KiB chunk with corrupt CRC records skipped offset 4096
    corrupt_chunk = bytearray(65536)
    corrupt_chunk[0:8] = b"ElfChnk\x00"
    corrupt_chunk[128:256] = b"\xff" * 128  # invalid chunk checksums
    corrupt_file = tmp_path / "corrupt_chunk.evtx"
    corrupt_file.write_bytes(_synthetic_evtx_header(chunk_count=1) + bytes(corrupt_chunk))
    res_corrupt = parse_evtx_file(corrupt_file)
    assert res_corrupt.evidence_source.skipped_count == 1
    assert res_corrupt.evidence_source.skipped_offsets == [4096]
