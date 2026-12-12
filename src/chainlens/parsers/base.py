"""Shared parser utilities: raw file hashing, lossless raw bytes, and safe metadata."""

from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from chainlens.crypto.canonical import MAX_SAFE_INT, MIN_SAFE_INT, canonical_json_bytes
from chainlens.models import EventLeaf, EvidenceSourceLeaf, RawEncoding, SourceType


@dataclass(frozen=True)
class ParseResult:
    """Result of parsing a single raw evidence file."""

    evidence_source: EvidenceSourceLeaf
    events: list[EventLeaf]


def utc_now_iso() -> str:
    """Return current UTC time formatted with microsecond precision."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def format_utc_iso(dt: datetime) -> str:
    """Format an aware datetime in UTC with microsecond precision."""
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def sha256_file(path: Path) -> tuple[str, int]:
    """Stream-hash a file with SHA-256 and return (hex_digest, byte_size)."""
    digest = hashlib.sha256()
    size = 0
    with path.open("rb") as fh:
        while chunk := fh.read(65536):
            digest.update(chunk)
            size += len(chunk)
    return digest.hexdigest(), size


def derive_evidence_id(
    file_sha256: str,
    source: SourceType,
    cli_params: dict[str, Any],
) -> str:
    """Derive a deterministic evidence_id bound to file hash, source, and CLI params."""
    payload = {
        "cli_params": cli_params,
        "file_sha256": file_sha256,
        "source": source,
    }
    return hashlib.sha256(canonical_json_bytes(payload)).hexdigest()[:24]


def decode_raw_bytes(raw_bytes: bytes) -> tuple[RawEncoding, str, str | None, str]:
    """Decode raw bytes strictly to UTF-8, or preserve losslessly as base64 on failure.

    Returns (raw_encoding, raw_payload, decoding_error, display_text).
    """
    try:
        text = raw_bytes.decode("utf-8", errors="strict")
        return "utf-8", text, None, text
    except UnicodeDecodeError as exc:
        b64 = base64.b64encode(raw_bytes).decode("ascii")
        err = f"UnicodeDecodeError@offset:{exc.start}"
        display = raw_bytes.decode("utf-8", errors="replace")
        return "base64", b64, err, display


def sanitize_metadata_value(value: Any) -> Any:
    """Coerce parser-extracted values into canon_version=1 safe types (no floats/oversized ints)."""
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, int):
        if value < MIN_SAFE_INT or value > MAX_SAFE_INT:
            return str(value)
        return value
    if isinstance(value, bytes):
        return base64.b64encode(value).decode("ascii")
    if isinstance(value, str):
        try:
            value.encode("utf-8", errors="strict")
            return value
        except UnicodeEncodeError:
            return base64.b64encode(value.encode("utf-8", errors="surrogatepass")).decode("ascii")
    if isinstance(value, list):
        return [sanitize_metadata_value(v) for v in value]
    if isinstance(value, dict):
        clean: dict[str, Any] = {}
        for k, v in value.items():
            key_str = str(k)
            if not key_str.isascii():
                key_str = key_str.encode("ascii", errors="replace").decode("ascii")
            clean[key_str] = sanitize_metadata_value(v)
        return clean
    return str(value)
