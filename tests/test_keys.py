"""Tests for Ed25519 keygen, domain-separated STH signing, and signature verification."""

from __future__ import annotations

from pathlib import Path

from chainlens.crypto.keys import (
    generate_keypair,
    load_private_key,
    load_public_key,
    sign_sth,
    verify_sth_signature,
)
from chainlens.crypto.merkle import EMPTY_TREE_HASH
from chainlens.models import SignedTreeHead, STHPayload


def test_sth_sign_and_verify_roundtrip(tmp_path: Path) -> None:
    priv_path, pub_path = generate_keypair(tmp_path / "keys")
    priv = load_private_key(priv_path)
    pub = load_public_key(pub_path)

    payload = STHPayload(
        tree_size=0,
        root_hash=EMPTY_TREE_HASH.hex(),
        timestamp_utc="2026-12-11T10:00:00.000000Z",
        prev_sth_hash=None,
    )
    sth = sign_sth(payload, priv)
    assert verify_sth_signature(sth, pub) is True


def test_sth_passphrase_key_and_tamper_failures(tmp_path: Path) -> None:
    passphrase = b"forensic-test-pass"
    priv_path, pub_path = generate_keypair(tmp_path / "keys", passphrase=passphrase)
    priv = load_private_key(priv_path, passphrase=passphrase)
    pub = load_public_key(pub_path)

    payload = STHPayload(
        tree_size=4,
        root_hash="aa" * 32,
        timestamp_utc="2026-12-11T10:00:00.000000Z",
        prev_sth_hash="bb" * 32,
    )
    sth = sign_sth(payload, priv)

    # Wrong public key fails
    _, other_pub_path = generate_keypair(tmp_path / "other_keys")
    assert verify_sth_signature(sth, load_public_key(other_pub_path)) is False

    # Tampered tree_size fails
    tampered_payload = sth.payload.model_copy(update={"tree_size": 5})
    tampered_sth = SignedTreeHead(
        payload=tampered_payload,
        sth_hash=sth.sth_hash,
        signature_hex=sth.signature_hex,
        public_key_hex=sth.public_key_hex,
    )
    assert verify_sth_signature(tampered_sth, pub) is False

    # Tampered signature fails
    bad_sig = "00" * 64
    tampered_sig_sth = sth.model_copy(update={"signature_hex": bad_sig})
    assert verify_sth_signature(tampered_sig_sth, pub) is False
