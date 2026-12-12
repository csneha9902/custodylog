"""Windows EVTX parser with SID/username separation and EventRecordID gap detection."""

from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from datetime import datetime
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as DefusedET
from Evtx.Evtx import Evtx

from chainlens.models import EventLeaf, EvidenceSourceLeaf, RecordIdGap
from chainlens.parsers.base import (
    ParseResult,
    decode_raw_bytes,
    derive_evidence_id,
    format_utc_iso,
    sanitize_metadata_value,
    sha256_file,
    utc_now_iso,
)

# Per-EventID extraction priority from EventData fields.
# System/Security/@UserID is always a SID (stored in user_sid), never a username.
_TARGET_FIRST_EVENT_IDS = frozenset(
    {"4624", "4625", "4648", "4720", "4722", "4723", "4724", "4725", "4726", "4732", "4738"}
)
_SUBJECT_FIRST_EVENT_IDS = frozenset({"1102", "4672", "7045", "4688", "4697"})

_EVENT_TYPE_MAP: dict[str, str] = {
    "104": "log_cleared",
    "1102": "log_cleared",
    "4624": "auth_success",
    "4625": "auth_failure",
    "4648": "explicit_logon",
    "4672": "special_privileges",
    "4688": "process_create",
    "4720": "account_created",
    "7045": "service_install",
}

_EVTX_TS_RE = re.compile(
    r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})?$"
)


def _strip_ns(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


def parse_evtx_timestamp(raw_ts: str) -> str:
    """Normalize Windows EVTX SystemTime (7 fractional digits or space/Z) to UTC microsecond ISO."""
    match = _EVTX_TS_RE.match(raw_ts.strip())
    if not match:
        raise ValueError(f"Unrecognized EVTX timestamp: {raw_ts!r}")
    date_part, time_part, frac_part, tz_part = match.groups()
    micro = int((frac_part or "").ljust(6, "0")[:6])
    tz_str = "+00:00" if tz_part in (None, "Z") else tz_part
    dt = datetime.fromisoformat(f"{date_part}T{time_part}.{micro:06d}{tz_str}")
    return format_utc_iso(dt)


def _extract_username(event_id: str | None, event_data: dict[str, str]) -> str | None:
    def _qualify(user_key: str, domain_key: str) -> str | None:
        user_val = event_data.get(user_key, "").strip()
        if not user_val or user_val == "-":
            return None
        dom_val = event_data.get(domain_key, "").strip()
        if dom_val and dom_val != "-":
            return f"{dom_val}\\{user_val}"
        return user_val

    if event_id in _TARGET_FIRST_EVENT_IDS:
        return _qualify("TargetUserName", "TargetDomainName") or _qualify(
            "SubjectUserName", "SubjectDomainName"
        )
    if event_id in _SUBJECT_FIRST_EVENT_IDS:
        return _qualify("SubjectUserName", "SubjectDomainName") or _qualify(
            "TargetUserName", "TargetDomainName"
        )
    if event_id == "104":
        user_val = event_data.get("SubjectUserName") or event_data.get("User")
        if user_val and user_val.strip() not in ("", "-"):
            return user_val.strip()
        return None
    return _qualify("TargetUserName", "TargetDomainName") or _qualify(
        "SubjectUserName", "SubjectDomainName"
    )


def parse_evtx_xml_record(
    raw_xml_bytes: bytes,
    *,
    evidence_id: str,
) -> tuple[EventLeaf, str, int | None]:
    """Parse a single EVTX XML record into an EventLeaf plus (channel, EventRecordID)."""
    raw_encoding, raw_payload, decoding_error, xml_text = decode_raw_bytes(raw_xml_bytes)
    root: ET.Element = DefusedET.fromstring(xml_text)

    system_elem = next((c for c in root if _strip_ns(c.tag) == "System"), None)
    if system_elem is None:
        raise ValueError("Missing <System> element in EVTX record")

    event_id: str | None = None
    record_id: int | None = None
    channel = "Unknown"
    host = "UNKNOWN"
    user_sid: str | None = None
    raw_ts = ""

    for child in system_elem:
        name = _strip_ns(child.tag)
        if name == "EventID" and child.text:
            event_id = child.text.strip()
        elif name == "EventRecordID" and child.text:
            record_id = int(child.text.strip())
        elif name == "Channel" and child.text:
            channel = child.text.strip()
        elif name == "Computer" and child.text:
            host = child.text.strip()
        elif name == "TimeCreated":
            raw_ts = child.attrib.get("SystemTime", "").strip()
        elif name == "Security":
            sid = child.attrib.get("UserID", "").strip()
            if sid:
                user_sid = sid

    if not raw_ts:
        raise ValueError("Missing SystemTime in EVTX record")
    timestamp_utc = parse_evtx_timestamp(raw_ts)

    event_data: dict[str, str] = {}
    for section_name in ("EventData", "UserData"):
        section = next((c for c in root if _strip_ns(c.tag) == section_name), None)
        if section is None:
            continue
        for elem in section.iter():
            tag = _strip_ns(elem.tag)
            if tag == "Data":
                key = elem.attrib.get("Name")
                if key and elem.text is not None:
                    event_data[key] = elem.text
            elif elem is not section and elem.text and elem.text.strip():
                event_data.setdefault(tag, elem.text.strip())

    user = _extract_username(event_id, event_data)
    event_type = _EVENT_TYPE_MAP.get(event_id or "", f"evtx_{event_id or 'unknown'}")

    metadata: dict[str, Any] = {"channel": channel}
    if record_id is not None:
        metadata["event_record_id"] = record_id
    for k, v in event_data.items():
        clean_key = k if k.isascii() else k.encode("ascii", errors="replace").decode("ascii")
        metadata[clean_key] = sanitize_metadata_value(v)

    summary_parts = [f"EVTX {event_id or '?'} ({channel})"]
    if user:
        summary_parts.append(f"user={user}")
    if "IpAddress" in event_data and event_data["IpAddress"] not in ("", "-"):
        summary_parts.append(f"src={event_data['IpAddress']}")
    if "ServiceName" in event_data:
        summary_parts.append(f"service={event_data['ServiceName']}")

    leaf = EventLeaf(
        evidence_id=evidence_id,
        source="evtx",
        timestamp_utc=timestamp_utc,
        timestamp_orig=raw_ts,
        tz_orig="UTC",
        tz_confidence="utc_native",
        host=host,
        user=user,
        user_sid=user_sid,
        event_type=event_type,
        event_id=event_id,
        message=" | ".join(summary_parts),
        metadata=sanitize_metadata_value(metadata),
        raw_encoding=raw_encoding,
        raw_payload=raw_payload,
        decoding_error=decoding_error,
    )
    return leaf, channel, record_id


def detect_record_id_gaps(channel_records: dict[str, list[int]]) -> list[RecordIdGap]:
    """Detect missing EventRecordID numbers per EVTX channel (pre-ingestion gap indicator)."""
    gaps: list[RecordIdGap] = []
    for channel, ids in sorted(channel_records.items()):
        if len(ids) < 2:
            continue
        sorted_ids = sorted(set(ids))
        for prev_id, curr_id in zip(sorted_ids, sorted_ids[1:], strict=False):
            if curr_id > prev_id + 1:
                gaps.append(
                    RecordIdGap(
                        channel=channel,
                        expected_start=prev_id + 1,
                        actual_next=curr_id,
                        missing_count=curr_id - prev_id - 1,
                    )
                )
    return gaps


def parse_evtx_file(path: Path) -> ParseResult:
    """Parse a Windows .evtx file into an EvidenceSourceLeaf and EventLeaf list."""
    file_sha256, file_size = sha256_file(path)
    if file_size < 4096:
        raise ValueError(f"EVTX file {path} truncated below 4096-byte header ({file_size} bytes)")
    cli_params: dict[str, Any] = {}
    evidence_id = derive_evidence_id(file_sha256, "evtx", cli_params)

    events: list[EventLeaf] = []
    skipped_offsets: list[int] = []
    channel_records: dict[str, list[int]] = {}

    with Evtx(str(path)) as evtx_log:
        header = evtx_log.get_file_header()
        if not header.verify():
            raise ValueError(f"EVTX file {path} has an invalid or corrupt file header")

        for chunk in evtx_log.chunks():
            if not chunk.verify():
                skipped_offsets.append(int(chunk.offset()))
                continue
            for record in chunk.records():
                try:
                    xml_str = record.xml()
                    leaf, channel, rec_id = parse_evtx_xml_record(
                        xml_str.encode("utf-8", errors="surrogateescape"),
                        evidence_id=evidence_id,
                    )
                    events.append(leaf)
                    if rec_id is not None:
                        channel_records.setdefault(channel, []).append(rec_id)
                except Exception:
                    skipped_offsets.append(int(record.offset()))

    trailing = (file_size - 4096) % 65536
    if trailing != 0:
        truncated_offset = 4096 + ((file_size - 4096) // 65536) * 65536
        skipped_offsets.append(truncated_offset)

    gaps = detect_record_id_gaps(channel_records)
    source_leaf = EvidenceSourceLeaf(
        evidence_id=evidence_id,
        source="evtx",
        file_name=path.name,
        file_sha256=file_sha256,
        file_size=file_size,
        ingested_at_utc=utc_now_iso(),
        cli_params=cli_params,
        skipped_count=len(skipped_offsets),
        skipped_offsets=skipped_offsets,
        record_id_gaps=gaps,
    )
    return ParseResult(evidence_source=source_leaf, events=events)
