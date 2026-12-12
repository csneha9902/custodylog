# Architectural Decision Log (`DECISIONS.md`)

Every non-trivial design choice in ChainLens is documented here with its rejected alternative and explicit trade-offs.

---

## 1. Python Canonical JSON Profile (`canon_version: 1`) over RFC 8785 (JCS)

- **Decision**: Use a locked-down Python deterministic canonical JSON profile (`sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=False`, `allow_nan=False`, UTF-8 bytes) with strict input validation (`canon_version: 1`).
- **Rejected**: Adding an RFC 8785 (JCS) library in v1.
- **Why**: There is a single Python verifier in v1 and no floating-point numbers in the data model, so cross-language JCS compatibility is unnecessary right now. To eliminate every place Python canonical JSON can diverge:
  - Floats are rejected at Pydantic validation time (store decimal/numeric strings if needed).
  - Integers outside `[-2^53, 2^53]` are rejected so a future JavaScript or Go verifier never hits precision loss (store oversized integers as strings).
  - Lone UTF-16 surrogates (`\uD800`–`\uDFFF`) are rejected in string fields and routed through the raw-bytes base64 path.
  - Zero Unicode normalization (NFC/NFKC) is applied—forensic evidence must remain byte-faithful.
  - All dictionary keys (`metadata` and nested objects) are restricted to ASCII (`key.isascii()`), eliminating UTF-8 code-point vs. UTF-16 code-unit sort-order divergence outside the BMP.
  - `canon_version: 1` is recorded in config and inside every signed STH payload so migrating to RFC 8785 later is a clean version bump.

## 2. RFC 6962 Merkle Tree (`0x00` / `0x01`) over a Plain Hash Chain

- **Decision**: Append-only binary Merkle tree with RFC 6962 domain separation (`0x00` leaf prefix, `0x01` interior node prefix).
- **Rejected**: Linear `H_i = SHA256(H_{i-1} || event_i)` hash chain.
- **Why**: A Merkle tree supports $O(\log n)$ stateless inclusion proofs for individual events and $O(\log n)$ consistency proofs between two Signed Tree Heads without re-reading the entire ledger. Domain separation prevents second-preimage attacks where an internal 64-byte node concatenation is passed off as a leaf.

## 3. Ed25519 over RSA-2048 or ECDSA

- **Decision**: Ed25519 via `cryptography` with a domain-separation prefix (`chainlens-sth-v1\x00`).
- **Rejected**: RSA-2048 or ECDSA (P-256).
- **Why**: Note that ECDSA can also be made deterministic via RFC 6979, so non-randomness alone is not the differentiator. Ed25519 eliminates curve/padding/hash parameter footguns, provides fast constant-time verification, and produces compact 32-byte public keys and 64-byte signatures with a minimal API surface.

## 4. `evidence_sources` Bound as Merkle Leaves

- **Decision**: Write each `evidence_source` metadata record (raw file name, raw SHA-256, file size, CLI parameters, skipped-record counts, EVTX `EventRecordID` gaps) into the Merkle tree as its own `"evidence_source"` leaf before its events.
- **Rejected**: Keeping `evidence_sources` in an unhashed SQLite table referenced only by `evidence_id`.
- **Why**: Otherwise an attacker could alter the recorded `file_sha256` or `--tz`/`--year` provenance metadata without triggering a Merkle mismatch.

## 5. Stored Canonical JSON + Typed Column Cross-Check

- **Decision**: Store both typed indexed columns in SQLite `STRICT` tables and the exact `canonical_json` leaf string; during `verify`, re-serialize the typed columns and assert byte equality against `canonical_json` *and* check `SHA256(0x00 || canonical_bytes)`.
- **Rejected**: Reconstructing JSON solely from SQLite columns (risks type-coercion drift) or trusting `canonical_json` alone (allows silent edits to indexed query columns).
- **Why**: Catches both column-only tampering and canonical-blob tampering while keeping indexed SQL queries fast.

## 6. SQLite Single-Transaction Atomic Ingest + Triggers

- **Decision**: Require SQLite `>= 3.37.0` (`STRICT` tables), enable `PRAGMA synchronous = FULL` and `PRAGMA fullfsync = ON` (`F_FULLFSYNC`) on macOS, wrap `evidence_source` leaves + `event` leaves + `merkle_nodes` + `sth` in one `BEGIN IMMEDIATE` transaction, and add `BEFORE UPDATE`/`BEFORE DELETE` triggers.
- **Rejected**: Multi-commit ingestion or relying on triggers as the security boundary.
- **Why**: Single-transaction commits prevent half-written ledgers on crash. Triggers catch accidental app bugs, while the Merkle ledger + off-host `--pinned-sth` catches adversarial raw-file edits (where an attacker drops triggers or edits the SQLite file directly).

## 7. Leaf Order = Ingestion Order (Not Timestamp Order)

- **Decision**: Assign `leaf_index` sequentially in append-only ingestion order.
- **Rejected**: Sorting leaves globally by `timestamp_utc`.
- **Why**: Evidence arrives from multiple hosts and sources across time; sorting globally would rewrite past tree prefixes on every new `ingest` and break RFC 6962 append-only consistency proofs.

## 8. CLI + Self-Contained Reports First (Web UI Optional Week 5)

- **Decision**: Prioritize the cryptographic ledger, lossless parsers, 300+ mutation test harness, manifest-first rule evaluation, and CSV/HTML reports over a live web server.
- **Rejected**: Building a React/HTMX frontend alongside the core ledger in the initial build.
- **Why**: Forensic credibility comes from a battle-tested verifier and honest evaluation metrics, not frontend boilerplate.

## 9. Pure-Python EVTX Parser (`python-evtx`) over Rust-Backed `evtx`

- **Decision**: Use pure-Python `python-evtx` + `defusedxml` with explicit `header.verify()`, `chunk.verify()`, and trailing-chunk length checks.
- **Rejected**: Rust-backed Python bindings (`evtx`).
- **Why**: Pure-Python avoids native extension compilation/wheel mismatches across Apple Silicon (`arm64`) and Linux CI and exposes chunk/record byte offsets directly. The trade-off is slower throughput on multi-hundred-MB EVTX archives; additionally, because `python-evtx`'s `records()` silently skips corrupt/truncated chunks, `parse_evtx_file` explicitly checks `chunk.verify()` and trailing partial chunks to log exact `skipped_offsets`.
