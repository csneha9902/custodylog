"""Single-command reproducible benchmark runner for ChainLens detection rules."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import defusedxml.ElementTree as DefusedET

from chainlens.detect.experimental import run_experimental_unusual_hours
from chainlens.detect.rules import run_detection_rules
from chainlens.eval.manifest import EvalCase, load_eval_manifest
from chainlens.models import Finding
from chainlens.parsers.base import sha256_file
from chainlens.parsers.evtx import parse_evtx_file, parse_evtx_xml_record
from chainlens.parsers.syslog import parse_syslog_file

CORE_RULES: tuple[str, ...] = ("CL-001", "CL-002", "CL-003", "CL-004", "CL-005")


@dataclass(frozen=True)
class RuleMetrics:
    """Per-rule precision, recall, and F1 with exact failure case IDs."""

    rule_id: str
    tp: int
    fp: int
    fn: int
    fp_cases: list[str]
    fn_cases: list[str]

    @property
    def precision(self) -> float:
        return self.tp / (self.tp + self.fp) if (self.tp + self.fp) else 0.0

    @property
    def recall(self) -> float:
        return self.tp / (self.tp + self.fn) if (self.tp + self.fn) else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return (2 * p * r / (p + r)) if (p + r) else 0.0


def _load_case_events(root: Path, case: EvalCase) -> list[tuple[int, dict[str, Any]]]:
    full_path = root / case.path
    if not full_path.exists():
        raise FileNotFoundError(
            f"Missing evaluation file {full_path}. Run `python scripts/download_samples.py` first."
        )

    if case.source == "evtx":
        res = parse_evtx_file(full_path)
        events = res.events
    elif case.source == "syslog":
        res = parse_syslog_file(full_path, year=case.year, tz=case.tz)
        events = res.events
    elif case.source == "evtx_xml_bundle":
        eid = sha256_file(full_path)[0][:24]
        xml_root = DefusedET.fromstring(full_path.read_text(encoding="utf-8"))
        events = []
        for elem in xml_root:
            xml_bytes = ET.tostring(elem, encoding="utf-8")
            leaf, _, _ = parse_evtx_xml_record(xml_bytes, evidence_id=eid)
            events.append(leaf)
    else:
        raise ValueError(f"Unsupported manifest source: {case.source}")

    return [(idx, ev.to_canonical_dict()) for idx, ev in enumerate(events)]


def run_benchmark(root: Path) -> tuple[list[RuleMetrics], list[tuple[str, list[Finding]]]]:
    """Run all manifest cases and return per-rule metrics plus per-case findings."""
    manifest = load_eval_manifest(root / "tests" / "eval_manifest.yaml")

    tp: dict[str, int] = dict.fromkeys(CORE_RULES, 0)
    fp: dict[str, int] = dict.fromkeys(CORE_RULES, 0)
    fn: dict[str, int] = dict.fromkeys(CORE_RULES, 0)
    fp_cases: dict[str, list[str]] = {r: [] for r in CORE_RULES}
    fn_cases: dict[str, list[str]] = {r: [] for r in CORE_RULES}
    per_case_findings: list[tuple[str, list[Finding]]] = []

    for case in manifest.cases:
        indexed = _load_case_events(root, case)
        findings = run_detection_rules(indexed)
        per_case_findings.append((case.case_id, findings))
        fired_rules = {f.rule_id for f in findings}
        expected = set(case.expected_rules)

        for rule_id in CORE_RULES:
            in_exp = rule_id in expected
            in_fired = rule_id in fired_rules
            if in_exp and in_fired:
                tp[rule_id] += 1
            elif not in_exp and in_fired:
                fp[rule_id] += 1
                fp_cases[rule_id].append(case.case_id)
            elif in_exp and not in_fired:
                fn[rule_id] += 1
                fn_cases[rule_id].append(case.case_id)

    metrics = [
        RuleMetrics(
            rule_id=r,
            tp=tp[r],
            fp=fp[r],
            fn=fn[r],
            fp_cases=fp_cases[r],
            fn_cases=fn_cases[r],
        )
        for r in CORE_RULES
    ]
    return metrics, per_case_findings


def run_experimental_benchmark(root: Path) -> list[tuple[str, set[str], set[str]]]:
    """Run CL-006 experimental cases separately from core metrics."""
    manifest = load_eval_manifest(root / "tests" / "eval_manifest.yaml")
    out: list[tuple[str, set[str], set[str]]] = []
    for case in manifest.experimental_cases:
        indexed = _load_case_events(root, case)
        findings = run_experimental_unusual_hours(indexed)
        out.append((case.case_id, set(case.expected_rules), {f.rule_id for f in findings}))
    return out


def format_markdown_table(metrics: list[RuleMetrics]) -> str:
    """Format benchmark metrics as a Markdown table."""
    lines = [
        "| Rule | TP | FP | FN | Precision | Recall | F1 | Failures (FP / FN) |",
        "| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |",
    ]
    for m in metrics:
        fail_notes = []
        if m.fp_cases:
            fail_notes.append("FP: " + ", ".join(m.fp_cases))
        if m.fn_cases:
            fail_notes.append("FN: " + ", ".join(m.fn_cases))
        fail_str = "; ".join(fail_notes) if fail_notes else "None"
        lines.append(
            f"| {m.rule_id} | {m.tp} | {m.fp} | {m.fn} | "
            f"{m.precision:.2f} | {m.recall:.2f} | {m.f1:.2f} | {fail_str} |"
        )
    return "\n".join(lines)


def main() -> None:
    root = Path(__file__).resolve().parents[3]
    metrics, _ = run_benchmark(root)
    print("### Core Rule Benchmark (Manifest-First)\n")
    print(format_markdown_table(metrics))

    exp = run_experimental_benchmark(root)
    print("\n### Experimental CL-006 (Synthetic Only)\n")
    for cid, expected, fired in exp:
        print(f"- {cid}: expected={sorted(expected)}, fired={sorted(fired)}")


if __name__ == "__main__":
    main()
