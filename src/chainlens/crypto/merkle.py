"""RFC 6962-style append-only SHA-256 Merkle tree, inclusion proofs, and consistency proofs.

Follows RFC 6962 §2.1 domain separation:
- Empty tree: SHA256(b"")
- Leaf hash:  SHA256(b"\\x00" + leaf_bytes)
- Node hash:  SHA256(b"\\x01" + left_hash + right_hash)
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence

EMPTY_TREE_HASH: bytes = hashlib.sha256(b"").digest()


class MerkleProofError(ValueError):
    """Raised on invalid Merkle proof parameters."""


def hash_leaf(leaf_data: bytes) -> bytes:
    """Compute RFC 6962 leaf hash SHA256(0x00 || leaf_data)."""
    return hashlib.sha256(b"\x00" + leaf_data).digest()


def hash_children(left: bytes, right: bytes) -> bytes:
    """Compute RFC 6962 interior node hash SHA256(0x01 || left || right)."""
    if len(left) != 32 or len(right) != 32:
        raise MerkleProofError("Child hashes must be 32 bytes each")
    return hashlib.sha256(b"\x01" + left + right).digest()


def _largest_power_of_two_less_than(n: int) -> int:
    if n <= 1:
        raise MerkleProofError(f"Expected n > 1, got {n}")
    return 1 << ((n - 1).bit_length() - 1)


def compute_root(leaf_hashes: Sequence[bytes]) -> bytes:
    """Compute the RFC 6962 Merkle Tree Hash (MTH) over pre-hashed 32-byte leaves."""
    n = len(leaf_hashes)
    if n == 0:
        return EMPTY_TREE_HASH
    if n == 1:
        return leaf_hashes[0]
    k = _largest_power_of_two_less_than(n)
    return hash_children(compute_root(leaf_hashes[:k]), compute_root(leaf_hashes[k:]))


def compute_root_from_data(leaves: Sequence[bytes]) -> bytes:
    """Compute the RFC 6962 Merkle Tree Hash directly from raw leaf byte payloads."""
    return compute_root([hash_leaf(item) for item in leaves])


def inclusion_proof(leaf_hashes: Sequence[bytes], index: int) -> list[bytes]:
    """Generate RFC 6962 §2.1.1 audit path PATH(index, D[0:n])."""
    n = len(leaf_hashes)
    if index < 0 or index >= n:
        raise MerkleProofError(f"Leaf index {index} out of range for tree size {n}")
    return _path(index, leaf_hashes)


def _path(m: int, hashes: Sequence[bytes]) -> list[bytes]:
    n = len(hashes)
    if n == 1:
        return []
    k = _largest_power_of_two_less_than(n)
    if m < k:
        return _path(m, hashes[:k]) + [compute_root(hashes[k:])]
    return _path(m - k, hashes[k:]) + [compute_root(hashes[:k])]


def verify_inclusion_hash(
    leaf_hash: bytes,
    index: int,
    tree_size: int,
    proof: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an RFC 6962 inclusion proof given a 32-byte leaf hash."""
    if len(leaf_hash) != 32 or len(expected_root) != 32:
        return False
    if tree_size <= 0 or index < 0 or index >= tree_size:
        return False
    if tree_size == 1:
        return len(proof) == 0 and leaf_hash == expected_root

    fn = index
    sn = tree_size - 1
    r = leaf_hash

    for p in proof:
        if len(p) != 32:
            return False
        if sn == 0:
            return False
        if (fn & 1) == 1 or fn == sn:
            r = hash_children(p, r)
            while fn != 0 and (fn & 1) == 0:
                fn >>= 1
                sn >>= 1
        else:
            r = hash_children(r, p)
        fn >>= 1
        sn >>= 1

    return sn == 0 and r == expected_root


def verify_inclusion(
    leaf_data: bytes,
    index: int,
    tree_size: int,
    proof: Sequence[bytes],
    expected_root: bytes,
) -> bool:
    """Verify an RFC 6962 inclusion proof from raw leaf bytes."""
    return verify_inclusion_hash(hash_leaf(leaf_data), index, tree_size, proof, expected_root)


def consistency_proof(leaf_hashes: Sequence[bytes], old_size: int, new_size: int) -> list[bytes]:
    """Generate RFC 6962 §2.1.2 consistency proof PROOF(old_size, D[0:new_size])."""
    if new_size > len(leaf_hashes):
        raise MerkleProofError(
            f"new_size {new_size} exceeds available leaves {len(leaf_hashes)}"
        )
    if old_size < 0 or new_size < 0 or old_size > new_size:
        raise MerkleProofError(f"Invalid sizes: old_size={old_size}, new_size={new_size}")
    if old_size == 0 or old_size == new_size:
        return []
    return _subproof(old_size, leaf_hashes[:new_size], True)


def _subproof(m: int, hashes: Sequence[bytes], start_from_left: bool) -> list[bytes]:
    n = len(hashes)
    if m == n:
        return [] if start_from_left else [compute_root(hashes)]
    k = _largest_power_of_two_less_than(n)
    if m <= k:
        return _subproof(m, hashes[:k], start_from_left) + [compute_root(hashes[k:])]
    return _subproof(m - k, hashes[k:], False) + [compute_root(hashes[:k])]


def verify_consistency(
    old_size: int,
    new_size: int,
    old_root: bytes,
    new_root: bytes,
    proof: Sequence[bytes],
) -> bool:
    """Verify an RFC 6962 §2.1.2 consistency proof between two tree heads."""
    if len(old_root) != 32 or len(new_root) != 32:
        return False
    if old_size < 0 or new_size < 0 or old_size > new_size:
        return False
    if old_size == 0:
        return len(proof) == 0 and (new_size > 0 or old_root == new_root == EMPTY_TREE_HASH)
    if old_size == new_size:
        return len(proof) == 0 and old_root == new_root
    if not proof:
        return False

    node = old_size - 1
    last_node = new_size - 1
    while (node & 1) == 1:
        node >>= 1
        last_node >>= 1

    proof_iter = iter(proof)
    try:
        if node != 0:
            first_elem = next(proof_iter)
            if len(first_elem) != 32:
                return False
            fn = first_elem
            sn = first_elem
        else:
            fn = old_root
            sn = old_root

        for p in proof_iter:
            if len(p) != 32 or last_node == 0:
                return False
            if (node & 1) == 1 or node == last_node:
                fn = hash_children(p, fn)
                sn = hash_children(p, sn)
                while node != 0 and (node & 1) == 0:
                    node >>= 1
                    last_node >>= 1
            else:
                sn = hash_children(sn, p)
            node >>= 1
            last_node >>= 1
    except StopIteration:
        return False

    return last_node == 0 and fn == old_root and sn == new_root
