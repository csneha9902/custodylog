"""Evaluation manifest loader for ChainLens benchmark."""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml


@dataclass(frozen=True)
class EvalCase:
    """Single labeled dataset entry from tests/eval_manifest.yaml."""

    case_id: str
    path: str
    source: str
    corpus_role: str
    expected_rules: list[str]
    year: int | None = None
    tz: str | None = None


@dataclass(frozen=True)
class EvalManifest:
    """Loaded evaluation manifest."""

    datasets: dict[str, Any]
    cases: list[EvalCase]
    experimental_cases: list[EvalCase]


def load_eval_manifest(manifest_path: Path) -> EvalManifest:
    """Load and parse tests/eval_manifest.yaml."""
    raw = yaml.safe_load(manifest_path.read_text(encoding="utf-8"))
    cases = [
        EvalCase(
            case_id=c["id"],
            path=c["path"],
            source=c["source"],
            corpus_role=c["corpus_role"],
            expected_rules=list(c.get("expected_rules", [])),
            year=c.get("year"),
            tz=c.get("tz"),
        )
        for c in raw.get("cases", [])
    ]
    exp = [
        EvalCase(
            case_id=c["id"],
            path=c["path"],
            source=c["source"],
            corpus_role=c["corpus_role"],
            expected_rules=list(c.get("expected_rules", [])),
            year=c.get("year"),
            tz=c.get("tz"),
        )
        for c in raw.get("experimental_cases", [])
    ]
    return EvalManifest(
        datasets=dict(raw.get("datasets", {})),
        cases=cases,
        experimental_cases=exp,
    )
