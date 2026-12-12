"""Standalone ledger verification, inclusion/consistency proofs, and STH checkpoints."""

from __future__ import annotations

import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from chainlens.crypto.keys import load_public_key, verify_sth_signature
from chainlens.crypto.merkle import (
    compute_root,
    consistency_proof,
    hash_leaf,
    inclusion_proof,
    verify_consistency,
    verify_inclusion_hash,
)
from chainlens.models import (
    EventLeaf,
    EvidenceSourceLeaf,
    RecordIdGap,
    SignedTreeHead,
    STHPayload,
)
from chainlens.parsers.base import derive_evidence_id
from chainlens.storage.db import compute_complete_subtree_nodes, connect_db


@dataclass(frozen=True)
class VerificationFailure:
    """A single integrity or cryptographic mismatch discovered by verify."""

    kind: str
    leaf_index: int | None
    detail: str


@dataclass(frozen=True)
class VerificationReport:
    """Full ledger verification summary."""

    ok: bool
    tree_size: int
    root_hash: str
    sth_count: int
    pinned_sth_checked: bool
    failures: list[VerificationFailure]


def _sth_from_row(row: sqlite3.Row) -> SignedTreeHead:
    canon_ver = int(row["canon_version"])
    if canon_ver != 1:
        raise ValueError(f"Unsupported STH canon_version: {canon_ver}")
    payload = STHPayload(
        canon_version=1,
        tree_size=int(row["tree_size"]),
        root_hash=str(row["root_hash"]),
        timestamp_utc=str(row["timestamp_utc"]),
        prev_sth_hash=row["prev_sth_hash"],
    )
    return SignedTreeHead(
        payload=payload,
        sth_hash=str(row["sth_hash"]),
        signature_hex=str(row["signature_hex"]),
        public_key_hex=str(row["public_key_hex"]),
    )


def load_latest_sth(db_path: Path) -> SignedTreeHead:
    """Return the latest SignedTreeHead stored in the ledger."""
    conn = connect_db(db_path, readonly=True)
    try:
        row = conn.execute("SELECT * FROM sths ORDER BY sth_id DESC LIMIT 1").fetchone()
        if row is None:
            raise ValueError("No SignedTreeHead records found in database")
        return _sth_from_row(row)
    finally:
        conn.close()


def export_checkpoint(db_path: Path, out_path: Path) -> SignedTreeHead:
    """Write the latest STH to a standalone JSON file for off-host pinning."""
    sth = load_latest_sth(db_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(sth.model_dump_json(indent=2), encoding="utf-8")
    return sth


def _diff_canonical_fields(reconstructed: dict[str, Any], stored_canon_json: str) -> str:
    """Return human-readable field diffs between reconstructed SQLite columns and canonical JSON."""
    try:
        stored_obj = json.loads(stored_canon_json)
    except Exception:
        return "canonical_json is not valid JSON"
    if not isinstance(stored_obj, dict):
        return "canonical_json is not a JSON object"
    diffs: list[str] = []
    for key in sorted(set(reconstructed) | set(stored_obj)):
        r_val = reconstructed.get(key)
        s_val = stored_obj.get(key)
        if r_val != s_val:
            diffs.append(f"{key}: column={r_val!r} vs canonical={s_val!r}")
    return "; ".join(diffs) if diffs else "canonical formatting mismatch"


def _reconstruct_source_leaf(row: sqlite3.Row) -> EvidenceSourceLeaf:
    gaps = [RecordIdGap.model_validate(g) for g in json.loads(row["record_id_gaps_json"])]
    return EvidenceSourceLeaf(
        evidence_id=row["evidence_id"],
        source=row["source"],
        file_name=row["file_name"],
        file_sha256=row["file_sha256"],
        file_size=int(row["file_size"]),
        ingested_at_utc=row["ingested_at_utc"],
        cli_params=json.loads(row["cli_params_json"]),
        skipped_count=int(row["skipped_count"]),
        skipped_offsets=json.loads(row["skipped_offsets_json"]),
        record_id_gaps=gaps,
    )


def _reconstruct_event_leaf(row: sqlite3.Row) -> EventLeaf:
    return EventLeaf(
        evidence_id=row["evidence_id"],
        source=row["source"],
        timestamp_utc=row["timestamp_utc"],
        timestamp_orig=row["timestamp_orig"],
        tz_orig=row["tz_orig"],
        tz_confidence=row["tz_confidence"],
        host=row["host"],
        user=row["user"],
        user_sid=row["user_sid"],
        event_type=row["event_type"],
        event_id=row["event_id"],
        message=row["message"],
        metadata=json.loads(row["metadata_json"]),
        raw_encoding=row["raw_encoding"],
        raw_payload=row["raw_payload"],
        decoding_error=row["decoding_error"],
    )


def verify_ledger(
    db_path: Path,
    pubkey_path: Path,
    *,
    pinned_sth_path: Path | None = None,
) -> VerificationReport:
    """Verify every leaf, column cross-check, Merkle root, STH chain, and optional pinned STH."""
    failures: list[VerificationFailure] = []
    pub_key = load_public_key(pubkey_path)
    conn = connect_db(db_path, readonly=True)

    try:
        leaf_rows = conn.execute(
            "SELECT leaf_index, leaf_type, canonical_json, leaf_hash "
            "FROM ledger_leaves ORDER BY leaf_index ASC"
        ).fetchall()
        source_rows = {
            int(r["leaf_index"]): r
            for r in conn.execute("SELECT * FROM evidence_sources").fetchall()
        }
        event_rows = {
            int(r["leaf_index"]): r for r in conn.execute("SELECT * FROM events").fetchall()
        }

        seen_source_indices: set[int] = set()
        seen_event_indices: set[int] = set()
        leaf_hashes: list[bytes] = []

        for expected_idx, row in enumerate(leaf_rows):
            idx = int(row["leaf_index"])
            if idx != expected_idx:
                failures.append(
                    VerificationFailure(
                        kind="leaf_index_gap_or_reorder",
                        leaf_index=idx,
                        detail=f"Expected leaf_index {expected_idx}, found {idx}",
                    )
                )

            canon_str: str = row["canonical_json"]
            stored_hash_hex: str = row["leaf_hash"]
            computed_hash = hash_leaf(canon_str.encode("utf-8"))
            if computed_hash.hex() != stored_hash_hex:
                failures.append(
                    VerificationFailure(
                        kind="leaf_hash_mismatch",
                        leaf_index=idx,
                        detail=f"Stored leaf_hash {stored_hash_hex} != {computed_hash.hex()}",
                    )
                )
            leaf_hashes.append(computed_hash)

            leaf_type = row["leaf_type"]
            if leaf_type == "evidence_source":
                src_row = source_rows.get(idx)
                if src_row is None:
                    failures.append(
                        VerificationFailure(
                            kind="missing_evidence_source_row",
                            leaf_index=idx,
                            detail="No matching row in evidence_sources",
                        )
                    )
                else:
                    seen_source_indices.add(idx)
                    try:
                        src_model = _reconstruct_source_leaf(src_row)
                        if src_model.canonical_str() != canon_str:
                            field_diff = _diff_canonical_fields(
                                src_model.to_canonical_dict(), canon_str
                            )
                            re_hash = hash_leaf(src_model.canonical_bytes()).hex()
                            failures.append(
                                VerificationFailure(
                                    kind="evidence_source_column_mismatch",
                                    leaf_index=idx,
                                    detail=(
                                        f"fields=[{field_diff}] | "
                                        f"expected_hash={computed_hash.hex()} "
                                        f"column_hash={re_hash}"
                                    ),
                                )
                            )
                        expected_eid = derive_evidence_id(
                            src_model.file_sha256, src_model.source, src_model.cli_params
                        )
                        if src_model.evidence_id != expected_eid:
                            failures.append(
                                VerificationFailure(
                                    kind="evidence_id_mismatch",
                                    leaf_index=idx,
                                    detail=f"evidence_id {src_model.evidence_id} != {expected_eid}",
                                )
                            )
                    except Exception as exc:
                        failures.append(
                            VerificationFailure(
                                kind="evidence_source_invalid",
                                leaf_index=idx,
                                detail=str(exc),
                            )
                        )
            elif leaf_type == "event":
                ev_row = event_rows.get(idx)
                if ev_row is None:
                    failures.append(
                        VerificationFailure(
                            kind="missing_event_row",
                            leaf_index=idx,
                            detail="No matching row in events",
                        )
                    )
                else:
                    seen_event_indices.add(idx)
                    try:
                        ev_model = _reconstruct_event_leaf(ev_row)
                        if ev_model.canonical_str() != canon_str:
                            field_diff = _diff_canonical_fields(
                                ev_model.to_canonical_dict(), canon_str
                            )
                            re_hash = hash_leaf(ev_model.canonical_bytes()).hex()
                            failures.append(
                                VerificationFailure(
                                    kind="event_column_mismatch",
                                    leaf_index=idx,
                                    detail=(
                                        f"fields=[{field_diff}] | "
                                        f"expected_hash={computed_hash.hex()} "
                                        f"column_hash={re_hash}"
                                    ),
                                )
                            )
                    except Exception as exc:
                        failures.append(
                            VerificationFailure(
                                kind="event_invalid",
                                leaf_index=idx,
                                detail=str(exc),
                            )
                        )
            else:
                failures.append(
                    VerificationFailure(
                        kind="unknown_leaf_type",
                        leaf_index=idx,
                        detail=f"Unknown leaf_type {leaf_type!r}",
                    )
                )

        # Detect orphan rows in evidence_sources or events
        for extra_idx in sorted(set(source_rows) - seen_source_indices):
            failures.append(
                VerificationFailure(
                    kind="orphan_evidence_source",
                    leaf_index=extra_idx,
                    detail="evidence_sources row has no matching evidence_source leaf",
                )
            )
        for extra_idx in sorted(set(event_rows) - seen_event_indices):
            failures.append(
                VerificationFailure(
                    kind="orphan_event",
                    leaf_index=extra_idx,
                    detail="events row has no matching event leaf",
                )
            )

        tree_size = len(leaf_hashes)
        computed_root_bytes = compute_root(leaf_hashes)
        computed_root_hex = computed_root_bytes.hex()

        # Verify merkle_nodes cache matches recomputed complete subtrees
        expected_nodes = {
            (lvl, nidx): h for lvl, nidx, h in compute_complete_subtree_nodes(leaf_hashes)
        }
        stored_nodes_rows = conn.execute(
            "SELECT level, node_index, node_hash FROM merkle_nodes"
        ).fetchall()
        stored_nodes = {
            (int(r["level"]), int(r["node_index"])): str(r["node_hash"])
            for r in stored_nodes_rows
        }
        if stored_nodes != expected_nodes:
            failures.append(
                VerificationFailure(
                    kind="merkle_nodes_cache_mismatch",
                    leaf_index=None,
                    detail="Cached merkle_nodes differ from recomputed tree nodes",
                )
            )

        # Verify STH chain
        sth_rows = conn.execute("SELECT * FROM sths ORDER BY sth_id ASC").fetchall()
        if not sth_rows:
            failures.append(
                VerificationFailure(
                    kind="missing_sth",
                    leaf_index=None,
                    detail="No SignedTreeHead entries present",
                )
            )

        expected_prev_hash: str | None = None
        prev_tree_size = 0
        latest_sth: SignedTreeHead | None = None

        for row in sth_rows:
            sth = _sth_from_row(row)
            latest_sth = sth
            if not verify_sth_signature(sth, pub_key):
                failures.append(
                    VerificationFailure(
                        kind="sth_invalid_signature",
                        leaf_index=None,
                        detail=f"STH sth_id={row['sth_id']} failed Ed25519 signature check",
                    )
                )
            if sth.payload.prev_sth_hash != expected_prev_hash:
                failures.append(
                    VerificationFailure(
                        kind="sth_chain_broken",
                        leaf_index=None,
                        detail=(
                            f"STH sth_id={row['sth_id']} prev_sth_hash mismatch: "
                            f"{sth.payload.prev_sth_hash} != {expected_prev_hash}"
                        ),
                    )
                )
            if sth.payload.tree_size < prev_tree_size or sth.payload.tree_size > tree_size:
                failures.append(
                    VerificationFailure(
                        kind="sth_invalid_tree_size",
                        leaf_index=None,
                        detail=(
                            f"STH sth_id={row['sth_id']} tree_size={sth.payload.tree_size} "
                            f"invalid for ledger size={tree_size}"
                        ),
                    )
                )
            else:
                expected_root_at_size = compute_root(leaf_hashes[: sth.payload.tree_size]).hex()
                if sth.payload.root_hash != expected_root_at_size:
                    failures.append(
                        VerificationFailure(
                            kind="sth_root_mismatch",
                            leaf_index=None,
                            detail=(
                                f"STH sth_id={row['sth_id']} root {sth.payload.root_hash} "
                                f"!= recomputed {expected_root_at_size}"
                            ),
                        )
                    )
            expected_prev_hash = sth.sth_hash
            prev_tree_size = sth.payload.tree_size

        if latest_sth is not None and latest_sth.payload.tree_size != tree_size:
            failures.append(
                VerificationFailure(
                    kind="uncommitted_tail_leaves",
                    leaf_index=latest_sth.payload.tree_size,
                    detail=(
                        f"Latest STH covers {latest_sth.payload.tree_size} leaves, "
                        f"but ledger has {tree_size}"
                    ),
                )
            )

        # Verify against off-host pinned STH if provided
        pinned_checked = False
        if pinned_sth_path is not None:
            pinned_checked = True
            pinned = SignedTreeHead.model_validate_json(pinned_sth_path.read_text(encoding="utf-8"))
            if not verify_sth_signature(pinned, pub_key):
                failures.append(
                    VerificationFailure(
                        kind="pinned_sth_invalid_signature",
                        leaf_index=None,
                        detail="Pinned STH itself failed Ed25519 signature check",
                    )
                )
            elif pinned.payload.tree_size > tree_size:
                failures.append(
                    VerificationFailure(
                        kind="ledger_truncated_below_pinned_sth",
                        leaf_index=None,
                        detail=(
                            f"Ledger size {tree_size} < pinned STH size {pinned.payload.tree_size}"
                        ),
                    )
                )
            else:
                proof = consistency_proof(leaf_hashes, pinned.payload.tree_size, tree_size)
                ok_cons = verify_consistency(
                    pinned.payload.tree_size,
                    tree_size,
                    bytes.fromhex(pinned.payload.root_hash),
                    computed_root_bytes,
                    proof,
                )
                if not ok_cons:
                    failures.append(
                        VerificationFailure(
                            kind="pinned_sth_consistency_failure",
                            leaf_index=None,
                            detail=(
                                f"Consistency proof failed from size {pinned.payload.tree_size} "
                                f"to current size {tree_size}"
                            ),
                        )
                    )

        return VerificationReport(
            ok=len(failures) == 0,
            tree_size=tree_size,
            root_hash=computed_root_hex,
            sth_count=len(sth_rows),
            pinned_sth_checked=pinned_checked,
            failures=failures,
        )
    finally:
        conn.close()


def prove_leaf_inclusion(db_path: Path, leaf_index: int) -> dict[str, Any]:
    """Generate a JSON-serializable inclusion proof bundle for a single leaf_index."""
    conn = connect_db(db_path, readonly=True)
    try:
        rows = conn.execute(
            "SELECT leaf_index, canonical_json, leaf_hash FROM ledger_leaves "
            "ORDER BY leaf_index ASC"
        ).fetchall()
        leaf_hashes = [bytes.fromhex(r["leaf_hash"]) for r in rows]
        proof = inclusion_proof(leaf_hashes, leaf_index)
        sth = load_latest_sth(db_path)
        return {
            "leaf_index": leaf_index,
            "tree_size": len(leaf_hashes),
            "root_hash": sth.payload.root_hash,
            "leaf_hash": leaf_hashes[leaf_index].hex(),
            "canonical_json": rows[leaf_index]["canonical_json"],
            "audit_path": [p.hex() for p in proof],
            "sth": sth.model_dump(mode="python"),
        }
    finally:
        conn.close()


def verify_inclusion_bundle(bundle: dict[str, Any], pubkey_path: Path) -> bool:
    """Statelessly verify an inclusion proof bundle against a trusted public key."""
    pub_key = load_public_key(pubkey_path)
    sth = SignedTreeHead.model_validate(bundle["sth"])
    if not verify_sth_signature(sth, pub_key):
        return False
    leaf_bytes = str(bundle["canonical_json"]).encode("utf-8")
    computed_leaf_hash = hash_leaf(leaf_bytes)
    if computed_leaf_hash.hex() != bundle["leaf_hash"]:
        return False
    proof = [bytes.fromhex(p) for p in bundle["audit_path"]]
    return verify_inclusion_hash(
        computed_leaf_hash,
        int(bundle["leaf_index"]),
        int(bundle["tree_size"]),
        proof,
        bytes.fromhex(sth.payload.root_hash),
    )


def prove_tree_consistency(
    db_path: Path, old_size: int, new_size: int | None = None
) -> dict[str, Any]:
    """Generate a JSON-serializable consistency proof between old_size and new_size."""
    conn = connect_db(db_path, readonly=True)
    try:
        rows = conn.execute(
            "SELECT leaf_hash FROM ledger_leaves ORDER BY leaf_index ASC"
        ).fetchall()
        leaf_hashes = [bytes.fromhex(r["leaf_hash"]) for r in rows]
        target_size = len(leaf_hashes) if new_size is None else new_size
        proof = consistency_proof(leaf_hashes, old_size, target_size)
        return {
            "old_size": old_size,
            "new_size": target_size,
            "old_root": compute_root(leaf_hashes[:old_size]).hex(),
            "new_root": compute_root(leaf_hashes[:target_size]).hex(),
            "consistency_path": [p.hex() for p in proof],
        }
    finally:
        conn.close()
