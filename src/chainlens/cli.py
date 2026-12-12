"""Typer CLI for ChainLens."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Annotated

import typer

from chainlens.crypto.keys import generate_keypair, load_private_key
from chainlens.detect.experimental import run_experimental_unusual_hours
from chainlens.detect.rules import run_detection_rules
from chainlens.models import SourceType
from chainlens.parsers.chrome import parse_chrome_history
from chainlens.parsers.evtx import parse_evtx_file
from chainlens.parsers.syslog import parse_syslog_file
from chainlens.report.csv_export import export_csv
from chainlens.report.html_export import export_html
from chainlens.storage.db import ingest_parse_result, load_events_with_indices, save_findings
from chainlens.storage.verify import (
    export_checkpoint,
    prove_leaf_inclusion,
    prove_tree_consistency,
    verify_inclusion_bundle,
    verify_ledger,
)

app = typer.Typer(help="ChainLens: tamper-evident forensic timeline builder")


@app.command()
def keygen(
    out_dir: Annotated[
        Path, typer.Option(help="Directory for signing.key and verify.pub")
    ] = Path("keys"),
) -> None:
    """Generate an Ed25519 signing/verification keypair."""
    priv_path, pub_path = generate_keypair(out_dir)
    typer.echo(f"Generated keys: private={priv_path} public={pub_path}")


@app.command()
def ingest(
    db: Annotated[Path, typer.Option(help="Path to ChainLens SQLite ledger")],
    key: Annotated[Path, typer.Option(help="Path to Ed25519 private signing.key")],
    source: Annotated[SourceType, typer.Option(help="Evidence type: evtx, syslog, or chrome")],
    evidence: Annotated[Path, typer.Argument(help="Path to raw evidence file")],
    year: Annotated[int | None, typer.Option(help="Syslog RFC 3164 year")] = None,
    tz: Annotated[
        str | None, typer.Option(help="Syslog RFC 3164 IANA timezone (e.g. UTC)")
    ] = None,
    host: Annotated[str, typer.Option(help="Host override for Chrome History")] = "UNKNOWN",
    user: Annotated[str | None, typer.Option(help="User override for Chrome History")] = None,
) -> None:
    """Parse raw evidence, bind provenance, append Merkle leaves, and sign a new STH."""
    if source == "evtx":
        parsed = parse_evtx_file(evidence)
    elif source == "syslog":
        parsed = parse_syslog_file(evidence, year=year, tz=tz)
    else:
        parsed = parse_chrome_history(evidence, host=host, user=user)

    priv = load_private_key(key)
    sth = ingest_parse_result(db, parsed, priv)
    typer.echo(
        f"Ingested {len(parsed.events)} events (+1 evidence_source leaf) | "
        f"skipped={parsed.evidence_source.skipped_count} | "
        f"gaps={len(parsed.evidence_source.record_id_gaps)} | "
        f"tree_size={sth.payload.tree_size} root={sth.payload.root_hash}"
    )


@app.command()
def checkpoint(
    db: Annotated[Path, typer.Option(help="Path to ChainLens SQLite ledger")],
    out: Annotated[Path, typer.Option(help="Output JSON path for off-host STH pinning")],
) -> None:
    """Export the latest Signed Tree Head for off-host pinning."""
    sth = export_checkpoint(db, out)
    typer.echo(f"Exported STH checkpoint (tree_size={sth.payload.tree_size}) to {out}")


@app.command()
def verify(
    db: Annotated[Path, typer.Option(help="Path to ChainLens SQLite ledger")],
    pubkey: Annotated[Path, typer.Option(help="Path to trusted Ed25519 verify.pub")],
    pinned_sth: Annotated[
        Path | None, typer.Option(help="Optional off-host pinned STH JSON")
    ] = None,
) -> None:
    """Verify full ledger integrity, column cross-checks, STH signatures, and pinned consistency."""
    report = verify_ledger(db, pubkey, pinned_sth_path=pinned_sth)
    if report.ok:
        typer.echo(
            f"VERIFIED | tree_size={report.tree_size} | sths={report.sth_count} | "
            f"pinned_checked={report.pinned_sth_checked} | root={report.root_hash}"
        )
        return

    typer.echo(f"TAMPER DETECTED ({len(report.failures)} failure(s)):")
    for failure in report.failures:
        typer.echo(f"  - [{failure.kind}] leaf_index={failure.leaf_index}: {failure.detail}")
    raise typer.Exit(code=1)


@app.command("prove-inclusion")
def prove_inclusion_cmd(
    db: Annotated[Path, typer.Option(help="Path to ChainLens SQLite ledger")],
    index: Annotated[int, typer.Option(help="0-based leaf_index to prove")],
    out: Annotated[Path | None, typer.Option(help="Optional output JSON path")] = None,
) -> None:
    """Generate an RFC 6962 inclusion proof bundle for a leaf index."""
    bundle = prove_leaf_inclusion(db, index)
    text = json.dumps(bundle, indent=2)
    if out is not None:
        out.write_text(text, encoding="utf-8")
        typer.echo(f"Wrote inclusion proof for leaf_index={index} to {out}")
    else:
        typer.echo(text)


@app.command("verify-inclusion")
def verify_inclusion_cmd(
    proof: Annotated[Path, typer.Option(help="Path to inclusion proof JSON bundle")],
    pubkey: Annotated[Path, typer.Option(help="Path to trusted Ed25519 verify.pub")],
) -> None:
    """Verify a standalone inclusion proof JSON bundle against a trusted public key."""
    bundle = json.loads(proof.read_text(encoding="utf-8"))
    if verify_inclusion_bundle(bundle, pubkey):
        typer.echo(
            f"INCLUSION VERIFIED | leaf_index={bundle['leaf_index']} | "
            f"tree_size={bundle['tree_size']}"
        )
    else:
        typer.echo("INCLUSION PROOF INVALID")
        raise typer.Exit(code=1)


@app.command("prove-consistency")
def prove_consistency_cmd(
    db: Annotated[Path, typer.Option(help="Path to ChainLens SQLite ledger")],
    old_size: Annotated[int, typer.Option(help="Earlier STH tree_size")],
    new_size: Annotated[
        int | None, typer.Option(help="Later STH tree_size (default current)")
    ] = None,
    out: Annotated[Path | None, typer.Option(help="Optional output JSON path")] = None,
) -> None:
    """Generate an RFC 6962 consistency proof between two tree sizes."""
    bundle = prove_tree_consistency(db, old_size, new_size)
    text = json.dumps(bundle, indent=2)
    if out is not None:
        out.write_text(text, encoding="utf-8")
        typer.echo(f"Wrote consistency proof ({old_size} -> {bundle['new_size']}) to {out}")
    else:
        typer.echo(text)


@app.command()
def detect(
    db: Annotated[Path, typer.Option(help="Path to ChainLens SQLite ledger")],
    experimental: Annotated[
        bool, typer.Option(help="Include experimental CL-006 detector")
    ] = False,
) -> None:
    """Run detection rules on ingested events and persist findings cache."""
    events = load_events_with_indices(db)
    findings = run_detection_rules(events)
    if experimental:
        findings.extend(run_experimental_unusual_hours(events))
    save_findings(db, findings)
    typer.echo(f"Detected {len(findings)} finding(s):")
    for f in findings:
        typer.echo(
            f"  [{f.rule_id} | {f.mitre_id} | {f.severity}] "
            f"leaves={f.leaf_indices} {f.summary}"
        )


@app.command()
def export(
    db: Annotated[Path, typer.Option(help="Path to ChainLens SQLite ledger")],
    pubkey: Annotated[Path, typer.Option(help="Path to trusted Ed25519 verify.pub")],
    out: Annotated[Path, typer.Option(help="Output file path")],
    fmt: Annotated[str, typer.Option("--format", help="Export format: html or csv")] = "html",
    pinned_sth: Annotated[
        Path | None, typer.Option(help="Optional pinned STH JSON")
    ] = None,
) -> None:
    """Verify ledger and export CSV or self-contained HTML report with proof status."""
    verification = verify_ledger(db, pubkey, pinned_sth_path=pinned_sth)
    events = load_events_with_indices(db)
    findings = run_detection_rules(events)
    if fmt == "csv":
        export_csv(db, out, verification)
    elif fmt == "html":
        export_html(db, out, verification, findings)
    else:
        raise typer.BadParameter(f"Unsupported format {fmt!r}; expected csv or html")
    typer.echo(f"Exported {fmt.upper()} report to {out} (verified={verification.ok})")


if __name__ == "__main__":
    app()
