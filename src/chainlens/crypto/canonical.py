"""Deterministic Python canonical JSON serialization (canon_version=1).

Note: This is a locked-down Python canonical JSON profile (sorted keys, compact
separators, UTF-8, no floats, integers bounded to [-2^53, 2^53], ASCII dict keys,
no lone surrogates, and no Unicode normalization), not RFC 8785 (JCS).
"""

from __future__ import annotations

import json
from typing import Any, Literal

CANON_VERSION: Literal[1] = 1
MAX_SAFE_INT = 2**53
MIN_SAFE_INT = -(2**53)


class CanonicalizationError(ValueError):
    """Raised when an input violates the canon_version=1 canonical JSON profile."""


def validate_no_lone_surrogates(value: str, *, path: str = "root") -> str:
    """Reject strings containing lone UTF-16 surrogates without normalizing Unicode."""
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError(
            f"Lone surrogate in string at {path}; route raw bytes via base64"
        ) from exc
    return value


def validate_canonical_value(
    value: Any,
    *,
    path: str = "root",
    ascii_keys_only: bool = True,
) -> Any:
    """Recursively validate that value conforms to canon_version=1 rules."""
    if value is None or isinstance(value, bool):
        return value

    if isinstance(value, float):
        raise CanonicalizationError(
            f"Float value {value!r} rejected at {path}; store numeric value as string"
        )

    if isinstance(value, int):
        if value < MIN_SAFE_INT or value > MAX_SAFE_INT:
            raise CanonicalizationError(
                f"Integer {value} at {path} exceeds safe range [{MIN_SAFE_INT}, {MAX_SAFE_INT}]; "
                "store as string"
            )
        return value

    if isinstance(value, str):
        return validate_no_lone_surrogates(value, path=path)

    if isinstance(value, list):
        return [
            validate_canonical_value(item, path=f"{path}[{idx}]", ascii_keys_only=ascii_keys_only)
            for idx, item in enumerate(value)
        ]

    if isinstance(value, dict):
        validated: dict[str, Any] = {}
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(f"Non-string dict key {key!r} at {path}")
            validate_no_lone_surrogates(key, path=f"{path}.<key:{key!r}>")
            if ascii_keys_only and not key.isascii():
                raise CanonicalizationError(f"Non-ASCII dict key {key!r} at {path}")
            validated[key] = validate_canonical_value(
                item, path=f"{path}.{key}", ascii_keys_only=ascii_keys_only
            )
        return validated

    raise CanonicalizationError(
        f"Unsupported type {type(value).__name__} at {path}; only JSON primitives allowed"
    )


def canonical_json_str(payload: dict[str, Any]) -> str:
    """Serialize a dict into canon_version=1 canonical JSON text."""
    validated = validate_canonical_value(payload, path="root", ascii_keys_only=True)
    return json.dumps(
        validated,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    )


def canonical_json_bytes(payload: dict[str, Any]) -> bytes:
    """Serialize a dict into canon_version=1 UTF-8 canonical JSON bytes."""
    text = canonical_json_str(payload)
    try:
        return text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise CanonicalizationError("Canonical JSON output failed strict UTF-8 encoding") from exc
