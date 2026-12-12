"""Pydantic data models for ChainLens ledger leaves, STHs, proofs, and findings."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from chainlens.crypto.canonical import (
    CANON_VERSION,
    CanonicalizationError,
    canonical_json_bytes,
    canonical_json_str,
    validate_canonical_value,
    validate_no_lone_surrogates,
)

SourceType = Literal["evtx", "syslog", "chrome"]
TzConfidence = Literal["utc_native", "explicit", "assumed_cli", "dst_fold_inferred"]
RawEncoding = Literal["utf-8", "base64"]
Severity = Literal["low", "medium", "high", "critical"]


class _StrictBase(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class RecordIdGap(_StrictBase):
    """Represents a gap in EVTX EventRecordID sequence detected at ingestion."""

    channel: str
    expected_start: int
    actual_next: int
    missing_count: int

    @field_validator("channel")
    @classmethod
    def _check_channel(cls, v: str) -> str:
        return validate_no_lone_surrogates(v, path="record_id_gap.channel")


class EvidenceSourceLeaf(_StrictBase):
    """Merkle leaf binding raw input artifact provenance and ingestion parameters."""

    canon_version: Literal[1] = CANON_VERSION
    leaf_type: Literal["evidence_source"] = "evidence_source"
    evidence_id: str
    source: SourceType
    file_name: str
    file_sha256: str
    file_size: int = Field(ge=0)
    ingested_at_utc: str
    cli_params: dict[str, Any] = Field(default_factory=dict)
    skipped_count: int = Field(default=0, ge=0)
    skipped_offsets: list[int] = Field(default_factory=list)
    record_id_gaps: list[RecordIdGap] = Field(default_factory=list)

    @field_validator("evidence_id", "file_name", "file_sha256", "ingested_at_utc")
    @classmethod
    def _check_strings(cls, v: str) -> str:
        return validate_no_lone_surrogates(v, path="evidence_source")

    @field_validator("cli_params", mode="before")
    @classmethod
    def _check_cli_params(cls, v: Any) -> dict[str, Any]:
        if not isinstance(v, dict):
            raise CanonicalizationError("cli_params must be a dict")
        validated: dict[str, Any] = validate_canonical_value(v, path="cli_params")
        return validated

    def to_canonical_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="python")

    def canonical_str(self) -> str:
        return canonical_json_str(self.to_canonical_dict())

    def canonical_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_canonical_dict())


class EventLeaf(_StrictBase):
    """Normalized forensic timeline event leaf stored in the Merkle ledger."""

    canon_version: Literal[1] = CANON_VERSION
    leaf_type: Literal["event"] = "event"
    evidence_id: str
    source: SourceType
    timestamp_utc: str
    timestamp_orig: str
    tz_orig: str
    tz_confidence: TzConfidence
    host: str
    user: str | None = None
    user_sid: str | None = None
    event_type: str
    event_id: str | None = None
    message: str
    metadata: dict[str, Any] = Field(default_factory=dict)
    raw_encoding: RawEncoding
    raw_payload: str
    decoding_error: str | None = None

    @field_validator(
        "evidence_id",
        "timestamp_utc",
        "timestamp_orig",
        "tz_orig",
        "host",
        "event_type",
        "message",
        "raw_payload",
    )
    @classmethod
    def _check_required_strings(cls, v: str) -> str:
        return validate_no_lone_surrogates(v, path="event")

    @field_validator("user", "user_sid", "event_id", "decoding_error")
    @classmethod
    def _check_optional_strings(cls, v: str | None) -> str | None:
        if v is None:
            return None
        return validate_no_lone_surrogates(v, path="event")

    @field_validator("metadata", mode="before")
    @classmethod
    def _check_metadata(cls, v: Any) -> dict[str, Any]:
        if not isinstance(v, dict):
            raise CanonicalizationError("metadata must be a dict")
        validated: dict[str, Any] = validate_canonical_value(v, path="metadata")
        return validated

    def to_canonical_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="python")

    def canonical_str(self) -> str:
        return canonical_json_str(self.to_canonical_dict())

    def canonical_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_canonical_dict())


class STHPayload(_StrictBase):
    """Canonical payload signed by Ed25519 to produce a Signed Tree Head."""

    canon_version: Literal[1] = CANON_VERSION
    tree_size: int = Field(ge=0)
    root_hash: str
    timestamp_utc: str
    prev_sth_hash: str | None = None

    def to_canonical_dict(self) -> dict[str, Any]:
        return self.model_dump(mode="python")

    def canonical_bytes(self) -> bytes:
        return canonical_json_bytes(self.to_canonical_dict())


class SignedTreeHead(_StrictBase):
    """Ed25519-signed tree head checkpoint."""

    payload: STHPayload
    sth_hash: str
    signature_hex: str
    public_key_hex: str


class Finding(_StrictBase):
    """Detection finding (derived from verified events; outside Merkle tree)."""

    rule_id: str
    mitre_id: str
    title: str
    severity: Severity
    experimental: bool = False
    leaf_indices: list[int]
    timestamp_utc: str
    host: str
    user: str | None = None
    summary: str
    details: dict[str, Any] = Field(default_factory=dict)
