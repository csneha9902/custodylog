"""Behavior tests for detection rules CL-001..CL-005, experimental CL-006, and CLI/exports."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from pathlib import Path

import defusedxml.ElementTree as DefusedET
from typer.testing import CliRunner

from chainlens.cli import app
from chainlens.detect.experimental import run_experimental_unusual_hours
from chainlens.detect.rules import run_detection_rules
from chainlens.parsers.evtx import parse_evtx_xml_record
from chainlens.parsers.syslog import parse_syslog_file

FIXTURES = Path(__file__).parent / "fixtures" / "benign_negatives"


def _load_xml_bundle(path: Path) -> list[tuple[int, dict[str, object]]]:
    root = DefusedET.fromstring(path.read_text(encoding="utf-8"))
    out = []
    for idx, elem in enumerate(root):
        leaf, _, _ = parse_evtx_xml_record(ET.tostring(elem, encoding="utf-8"), evidence_id="ev-1")
        out.append((idx, leaf.to_canonical_dict()))
    return out


def test_cl005_4672_joined_to_4624_excludes_logontype_5() -> None:
    benign_service = _load_xml_bundle(FIXTURES / "service_4624_4672.xml_bundle")
    assert run_detection_rules(benign_service) == []

    admin_rdp = _load_xml_bundle(FIXTURES / "admin_rdp_4624_4672.xml_bundle")
    findings = run_detection_rules(admin_rdp)
    assert len(findings) == 1
    assert findings[0].rule_id == "CL-005"
    assert findings[0].details["logon_type"] == "10"
    assert findings[0].leaf_indices == [0, 1]


def test_cl001_below_threshold_is_negative_and_above_is_positive(tmp_path: Path) -> None:
    normal_log = parse_syslog_file(FIXTURES / "normal_sshd.log", year=2026, tz="UTC")
    indexed_norm = [(i, ev.to_canonical_dict()) for i, ev in enumerate(normal_log.events)]
    assert run_detection_rules(indexed_norm) == []

    brute_log = tmp_path / "brute.log"
    lines = [
        f"Jun  1 12:00:0{i} h1 sshd[{i}]: "
        "Failed password for bob from 198.51.100.7 port 2222 ssh2\n"
        for i in range(5)
    ]
    lines.append(
        "Jun  1 12:00:10 h1 sshd[9]: Accepted password for bob from 198.51.100.7 port 2222 ssh2\n"
    )
    brute_log.write_text("".join(lines), encoding="utf-8")
    parsed_brute = parse_syslog_file(brute_log, year=2026, tz="UTC")
    findings = run_detection_rules(
        [(i, ev.to_canonical_dict()) for i, ev in enumerate(parsed_brute.events)]
    )
    assert [f.rule_id for f in findings] == ["CL-001"]
    assert len(findings[0].leaf_indices) == 6


def test_cl002_requires_security_1102_or_system_104() -> None:
    unrelated_104 = [
        (
            0,
            {
                "source": "evtx",
                "event_id": "104",
                "event_type": "log_cleared",
                "timestamp_utc": "2026-06-01T10:00:00.000000Z",
                "host": "WIN-1",
                "user": "SYSTEM",
                "metadata": {"channel": "Microsoft-Windows-Ntfs/Operational"},
            },
        )
    ]
    assert run_detection_rules(unrelated_104) == []


def test_experimental_cl006_synthetic_unusual_hour() -> None:
    parsed = parse_syslog_file(FIXTURES / "unusual_hours_sshd.log", year=2026, tz="UTC")
    indexed = [(i, ev.to_canonical_dict()) for i, ev in enumerate(parsed.events)]
    findings = run_experimental_unusual_hours(indexed)
    assert len(findings) == 1
    assert findings[0].rule_id == "CL-006"
    assert findings[0].experimental is True
    assert findings[0].details["utc_hour"] == 3


def test_cli_end_to_end_and_report_exports(tmp_path: Path) -> None:
    runner = CliRunner()
    keys_dir = tmp_path / "keys"
    db_path = tmp_path / "case.db"
    ckpt_path = tmp_path / "ckpt.sth.json"
    html_out = tmp_path / "report.html"
    csv_out = tmp_path / "report.csv"

    r = runner.invoke(app, ["keygen", "--out-dir", str(keys_dir)])
    assert r.exit_code == 0, r.output

    r = runner.invoke(
        app,
        [
            "ingest",
            "--db",
            str(db_path),
            "--key",
            str(keys_dir / "signing.key"),
            "--source",
            "syslog",
            "--year",
            "2026",
            "--tz",
            "UTC",
            str(FIXTURES / "normal_sshd.log"),
        ],
    )
    assert r.exit_code == 0, r.output

    r = runner.invoke(app, ["checkpoint", "--db", str(db_path), "--out", str(ckpt_path)])
    assert r.exit_code == 0, r.output

    r = runner.invoke(
        app,
        [
            "verify",
            "--db",
            str(db_path),
            "--pubkey",
            str(keys_dir / "verify.pub"),
            "--pinned-sth",
            str(ckpt_path),
        ],
    )
    assert r.exit_code == 0 and "VERIFIED" in r.output

    r = runner.invoke(
        app,
        [
            "export",
            "--db",
            str(db_path),
            "--pubkey",
            str(keys_dir / "verify.pub"),
            "--format",
            "html",
            "--out",
            str(html_out),
            "--pinned-sth",
            str(ckpt_path),
        ],
    )
    assert r.exit_code == 0, r.output
    html_text = html_out.read_text(encoding="utf-8")
    assert "VERIFIED" in html_text
    assert "NOT covered:" in html_text

    r = runner.invoke(
        app,
        [
            "export",
            "--db",
            str(db_path),
            "--pubkey",
            str(keys_dir / "verify.pub"),
            "--format",
            "csv",
            "--out",
            str(csv_out),
        ],
    )
    assert r.exit_code == 0, r.output
    assert "chainlens_verify_status=VERIFIED" in csv_out.read_text(encoding="utf-8")
