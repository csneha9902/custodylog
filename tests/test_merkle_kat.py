"""RFC 6962 Merkle tree KATs, domain-separation tests, and exhaustive proof tests.

Reference hash constants verified directly against transparency-dev/merkle
(formerly google/trillian) `rfc6962/rfc6962_test.go`:
- Empty tree MTH({}):   e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
- Empty leaf MTH({""}): 6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d
- Leaf MTH({"L123456"}):395aa064aa4c29f7010acfe3f25db9485bbd4b91897b6ad7ad547639252b4d56
"""

from __future__ import annotations

import hashlib

from chainlens.crypto.merkle import (
    EMPTY_TREE_HASH,
    compute_root,
    compute_root_from_data,
    consistency_proof,
    hash_children,
    hash_leaf,
    inclusion_proof,
    verify_consistency,
    verify_inclusion,
)


def test_rfc6962_reference_kats() -> None:
    assert (
        EMPTY_TREE_HASH.hex()
        == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert compute_root([]) == EMPTY_TREE_HASH

    # transparency-dev/merkle rfc6962_test.go KATs:
    assert (
        hash_leaf(b"").hex()
        == "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d"
    )
    assert compute_root_from_data([b""]) == hash_leaf(b"")
    assert (
        hash_leaf(b"L123456").hex()
        == "395aa064aa4c29f7010acfe3f25db9485bbd4b91897b6ad7ad547639252b4d56"
    )

    # 3-leaf tree: H(0x01 || H(0x01 || H(0x00||d0) || H(0x00||d1)) || H(0x00||d2))
    d0, d1, d2 = b"leaf-0", b"leaf-1", b"leaf-2"
    h0 = hashlib.sha256(b"\x00" + d0).digest()
    h1 = hashlib.sha256(b"\x00" + d1).digest()
    h2 = hashlib.sha256(b"\x00" + d2).digest()
    h01 = hashlib.sha256(b"\x01" + h0 + h1).digest()
    expected_root_3 = hashlib.sha256(b"\x01" + h01 + h2).digest()
    assert compute_root_from_data([d0, d1, d2]) == expected_root_3


def test_second_preimage_domain_separation() -> None:
    left = hash_leaf(b"a")
    right = hash_leaf(b"b")
    internal = hash_children(left, right)
    forged_leaf = hash_leaf(left + right)
    assert forged_leaf != internal


def test_inclusion_proofs_exhaustive_and_tamper_failures() -> None:
    max_n = 16
    leaves = [f"event-{i}".encode() for i in range(max_n)]
    leaf_hashes = [hash_leaf(x) for x in leaves]

    for n in range(1, max_n + 1):
        sub_hashes = leaf_hashes[:n]
        root = compute_root(sub_hashes)
        for idx in range(n):
            proof = inclusion_proof(sub_hashes, idx)
            assert verify_inclusion(leaves[idx], idx, n, proof, root) is True

            # Tampered leaf payload fails
            assert verify_inclusion(b"tampered", idx, n, proof, root) is False

            # Wrong index fails (when n > 1)
            if n > 1:
                wrong_idx = (idx + 1) % n
                assert verify_inclusion(leaves[idx], wrong_idx, n, proof, root) is False

            # Tampered proof node fails
            if proof:
                bad_proof = list(proof)
                bad_proof[0] = bytes([bad_proof[0][0] ^ 0xFF]) + bad_proof[0][1:]
                assert verify_inclusion(leaves[idx], idx, n, bad_proof, root) is False


def test_consistency_proofs_exhaustive_and_history_rewrite_failures() -> None:
    max_n = 16
    leaves = [f"entry-{i}".encode() for i in range(max_n)]
    leaf_hashes = [hash_leaf(x) for x in leaves]

    for old_size in range(0, max_n + 1):
        old_root = compute_root(leaf_hashes[:old_size])
        for new_size in range(old_size, max_n + 1):
            new_root = compute_root(leaf_hashes[:new_size])
            proof = consistency_proof(leaf_hashes[:new_size], old_size, new_size)
            assert verify_consistency(old_size, new_size, old_root, new_root, proof) is True

            # Mutating an earlier leaf breaks consistency against old_root
            if old_size >= 1 and new_size > old_size:
                rewritten = list(leaf_hashes[:new_size])
                rewritten[0] = hash_leaf(b"rewritten-history")
                rewritten_root = compute_root(rewritten)
                rewritten_proof = consistency_proof(rewritten, old_size, new_size)
                assert not verify_consistency(
                    old_size, new_size, old_root, rewritten_root, rewritten_proof
                )

    # Reordering two leaves within prefix fails consistency
    orig_hashes = [hash_leaf(f"e-{i}".encode()) for i in range(8)]
    old_root_4 = compute_root(orig_hashes[:4])
    swapped = list(orig_hashes)
    swapped[1], swapped[2] = swapped[2], swapped[1]
    swapped_root_8 = compute_root(swapped)
    swapped_proof = consistency_proof(swapped, 4, 8)
    assert verify_consistency(4, 8, old_root_4, swapped_root_8, swapped_proof) is False

    # Shrinking tree (old_size > new_size) is rejected
    assert verify_consistency(5, 4, compute_root(orig_hashes[:5]), old_root_4, []) is False
