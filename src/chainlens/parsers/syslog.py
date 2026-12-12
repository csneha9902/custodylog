"""Linux syslog / auth.log parser (RFC 3164 & RFC 5424) with DST fold and raw-bytes support."""

from __future__ import annotations

import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from chainlens.models import EventLeaf, EvidenceSourceLeaf, TzConfidence
from chainlens.parsers.base import (
    ParseResult,
    decode_raw_bytes,
    derive_evidence_id,
    format_utc_iso,
    sanitize_metadata_value,
    sha256_file,
    utc_now_iso,
)

_MONTHS: dict[str, int] = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}

# RFC 3164: optional <PRI>, Mon DD HH:MM:SS, host, tag[pid]: message
_RFC3164_RE = re.compile(
    r"^(?:<\d+>)?"
    r"(?P<ts>(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<prog>[A-Za-z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.*)$"
)

# RFC 5424: <PRI>VERSION SP TIMESTAMP SP HOSTNAME SP APP-NAME SP PROCID SP MSGID SP SD MSG
_RFC5424_RE = re.compile(
    r"^<\d+>\d+\s+"
    r"(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r"(?P<host>\S+)\s+(?P<prog>\S+)\s+(?P<pid>\S+)\s+(?P<msgid>\S+)\s+"
    r"(?:\[.*?\]|-)\s*(?P<msg>.*)$"
)

_SSH_FAIL_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?P<invalid>invalid user\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SSH_ACCEPT_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)"
)
_SUDO_RE = re.compile(
    r"^(?P<invoker>\S+)\s*:.*USER=(?P<target>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
_USERADD_RE = re.compile(r"new user:\s*name=(?P<user>[^,\s]+)")


def _resolve_rfc3164_timestamp(
    ts_str: str,
    *,
    active_year: int,
    prev_month: int | None,
    prev_utc: datetime | None,
    tz_name: str,
    year_explicit: bool,
    tz_explicit: bool,
) -> tuple[datetime, int, int, TzConfidence, bool]:
    """Parse RFC 3164 timestamp with Dec->Jan rollover and DST fall-back fold handling."""
    parts = ts_str.split()
    month = _MONTHS[parts[0]]
    day = int(parts[1])
    hour, minute, second = (int(x) for x in parts[2].split(":"))

    if prev_month == 12 and month == 1:
        active_year += 1

    zi = ZoneInfo(tz_name)
    naive = datetime(active_year, month, day, hour, minute, second)

    dt0 = naive.replace(tzinfo=zi, fold=0)
    dt1 = naive.replace(tzinfo=zi, fold=1)
    utc0 = dt0.astimezone(UTC)
    utc1 = dt1.astimezone(UTC)

    dst_ambiguous = utc0 != utc1
    if dst_ambiguous:
        chosen_utc = utc1 if prev_utc is not None and utc0 < prev_utc <= utc1 else utc0
        confidence: TzConfidence = "dst_fold_inferred"
    else:
        chosen_utc = utc0
        confidence = "explicit" if (year_explicit and tz_explicit) else "assumed_cli"

    return chosen_utc, active_year, month, confidence, dst_ambiguous


def _classify_syslog_message(
    prog: str, msg: str
) -> tuple[str, str | None, dict[str, Any]]:
    meta: dict[str, Any] = {"program": prog}
    if m := _SSH_FAIL_RE.search(msg):
        meta["auth_method"] = m.group("method")
        meta["src_ip"] = m.group("ip")
        meta["port"] = int(m.group("port"))
        meta["invalid_user"] = bool(m.group("invalid"))
        return "auth_failure", m.group("user"), meta
    if m := _SSH_ACCEPT_RE.search(msg):
        meta["auth_method"] = m.group("method")
        meta["src_ip"] = m.group("ip")
        meta["port"] = int(m.group("port"))
        return "auth_success", m.group("user"), meta
    if prog == "sudo" and (m := _SUDO_RE.search(msg)):
        meta["target_user"] = m.group("target")
        meta["command"] = m.group("cmd").strip()
        return "sudo_exec", m.group("invoker"), meta
    if prog in ("useradd", "adduser") and (m := _USERADD_RE.search(msg)):
        return "account_created", m.group("user"), meta
    return f"syslog_{prog}", None, meta


def parse_syslog_file(
    path: Path,
    *,
    year: int | None = None,
    tz: str | None = None,
) -> ParseResult:
    """Parse RFC 3164/5424 syslog/auth.log file preserving raw bytes on invalid UTF-8."""
    file_sha256, file_size = sha256_file(path)
    year_explicit = year is not None
    tz_explicit = tz is not None
    active_year = year if year is not None else datetime.now(UTC).year
    tz_name = tz if tz is not None else "UTC"
    # Validate tz_name eagerly
    ZoneInfo(tz_name)

    cli_params: dict[str, Any] = {
        "tz": tz_name,
        "tz_explicit": tz_explicit,
        "year": active_year,
        "year_explicit": year_explicit,
    }
    evidence_id = derive_evidence_id(file_sha256, "syslog", cli_params)

    events: list[EventLeaf] = []
    skipped_offsets: list[int] = []
    prev_month: int | None = None
    prev_utc: datetime | None = None

    with path.open("rb") as fh:
        byte_offset = 0
        for raw_line in fh:
            line_offset = byte_offset
            byte_offset += len(raw_line)
            stripped = raw_line.rstrip(b"\r\n")
            if not stripped:
                continue

            raw_encoding, raw_payload, decoding_error, display_line = decode_raw_bytes(stripped)

            if m5424 := _RFC5424_RE.match(display_line):
                raw_ts = m5424.group("ts")
                dt = datetime.fromisoformat(raw_ts.replace("Z", "+00:00"))
                dt_utc = dt.astimezone(UTC)
                prev_utc = dt_utc
                host = m5424.group("host")
                prog = m5424.group("prog")
                pid = m5424.group("pid")
                msg = m5424.group("msg")
                if raw_ts.endswith("Z"):
                    tz_orig = "UTC"
                else:
                    tz_orig = raw_ts[-6:] if len(raw_ts) >= 6 else "UNKNOWN"
                confidence: TzConfidence = "explicit"
                dst_ambiguous = False
            elif m3164 := _RFC3164_RE.match(display_line):
                raw_ts = m3164.group("ts")
                dt_utc, active_year, prev_month, confidence, dst_ambiguous = (
                    _resolve_rfc3164_timestamp(
                        raw_ts,
                        active_year=active_year,
                        prev_month=prev_month,
                        prev_utc=prev_utc,
                        tz_name=tz_name,
                        year_explicit=year_explicit,
                        tz_explicit=tz_explicit,
                    )
                )
                prev_utc = dt_utc
                host = m3164.group("host")
                prog = m3164.group("prog")
                pid = m3164.group("pid") or "-"
                msg = m3164.group("msg")
                tz_orig = tz_name if tz_explicit else "UNKNOWN"
            else:
                skipped_offsets.append(line_offset)
                continue

            event_type, user, meta = _classify_syslog_message(prog, msg)
            if pid != "-":
                meta["pid"] = pid
            if dst_ambiguous:
                meta["dst_ambiguous"] = True

            events.append(
                EventLeaf(
                    evidence_id=evidence_id,
                    source="syslog",
                    timestamp_utc=format_utc_iso(dt_utc),
                    timestamp_orig=raw_ts,
                    tz_orig=tz_orig,
                    tz_confidence=confidence,
                    host=host,
                    user=user,
                    user_sid=None,
                    event_type=event_type,
                    event_id=prog,
                    message=msg,
                    metadata=sanitize_metadata_value(meta),
                    raw_encoding=raw_encoding,
                    raw_payload=raw_payload,
                    decoding_error=decoding_error,
                )
            )

    source_leaf = EvidenceSourceLeaf(
        evidence_id=evidence_id,
        source="syslog",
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
