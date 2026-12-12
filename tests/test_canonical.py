"""Tests for canon_version=1 deterministic canonical JSON profile and golden fixtures."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from chainlens.crypto.canonical import (
    MAX_SAFE_INT,
    CanonicalizationError,
    canonical_json_bytes,
    canonical_json_str,
)
from chainlens.models import EventLeaf, STHPayload

FIXTURE_PATH = Path(__file__).parent / "fixtures" / "canonical_golden.json"


def test_canonical_rejects_floats() -> None:
    with pytest.raises(CanonicalizationError, match="Float"):
        canonical_json_bytes({"duration": 1.25})

    with pytest.raises((CanonicalizationError, ValidationError), match="Float"):
        EventLeaf(
            evidence_id="ev-1",
            source="syslog",
            timestamp_utc="2026-01-01T00:00:00.000000Z",
            timestamp_orig="Jan  1 00:00:00",
            tz_orig="UTC",
            tz_confidence="explicit",
            host="h1",
            event_type="test",
            message="m",
            metadata={"score": 0.99},
            raw_encoding="utf-8",
            raw_payload="raw",
        )


def test_canonical_large_int_boundary() -> None:
    # Exactly 2^53 and -2^53 are allowed; bools are NOT confused with ints.
    ok = canonical_json_str({"ok_pos": MAX_SAFE_INT, "ok_neg": -MAX_SAFE_INT, "flag": True})
    assert '"ok_pos":9007199254740992' in ok

    with pytest.raises(CanonicalizationError, match="safe range"):
        canonical_json_bytes({"too_big": MAX_SAFE_INT + 1})

    with pytest.raises(CanonicalizationError, match="safe range"):
        canonical_json_bytes({"too_small": -MAX_SAFE_INT - 1})


def test_canonical_rejects_lone_surrogates() -> None:
    with pytest.raises(CanonicalizationError, match="Lone surrogate"):
        canonical_json_bytes({"bad": "abc\ud800def"})

    with pytest.raises((CanonicalizationError, ValidationError), match="Lone surrogate"):
        EventLeaf(
            evidence_id="ev-1",
            source="syslog",
            timestamp_utc="2026-01-01T00:00:00.000000Z",
            timestamp_orig="Jan  1 00:00:00",
            tz_orig="UTC",
            tz_confidence="explicit",
            host="h1",
            event_type="test",
            message="m",
            metadata={"k": "bad\udfff"},
            raw_encoding="utf-8",
            raw_payload="raw",
        )


def test_canonical_no_unicode_normalization() -> None:
    nfd = canonical_json_bytes({"name": "cafe\u0301"})
    nfc = canonical_json_bytes({"name": "caf\u00e9"})
    assert nfd != nfc


def test_canonical_requires_ascii_keys() -> None:
    with pytest.raises(CanonicalizationError, match="Non-ASCII dict key"):
        canonical_json_bytes({"café": "1"})

    with pytest.raises(CanonicalizationError, match="Non-ASCII dict key"):
        canonical_json_bytes({"nested": {"\U0001f512": "lock"}})


def test_sth_payload_includes_canon_version() -> None:
    sth = STHPayload(
        tree_size=0,
        root_hash="e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        timestamp_utc="2026-01-01T00:00:00.000000Z",
        prev_sth_hash=None,
    )
    assert '"canon_version":1' in sth.canonical_bytes().decode("utf-8")


def test_canonical_golden_fixtures() -> None:
    fixtures: dict[str, dict[str, Any]] = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    assert set(fixtures.keys()) == {
        "non_ascii_nfd_preserved",
        "empty_string_vs_null",
        "large_int_boundary",
        "invalid_utf8_base64",
    }

    for name, case in fixtures.items():
        ev = EventLeaf.model_validate(case["event"])
        canon_bytes = ev.canonical_bytes()
        assert canon_bytes.decode("utf-8") == case["canonical_utf8"], name
        assert hashlib.sha256(canon_bytes).hexdigest() == case["canonical_sha256"], name
        assert hashlib.sha256(b"\x00" + canon_bytes).hexdigest() == case["rfc6962_leaf_sha256"], (
            name
        )
