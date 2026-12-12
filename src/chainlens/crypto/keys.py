"""Ed25519 key management and domain-separated Signed Tree Head (STH) signing."""

from __future__ import annotations

import hashlib
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from chainlens.models import SignedTreeHead, STHPayload

STH_SIGNING_DOMAIN = b"chainlens-sth-v1\x00"


def generate_keypair(
    out_dir: Path,
    passphrase: bytes | None = None,
) -> tuple[Path, Path]:
    """Generate an Ed25519 keypair in out_dir (signing.key + verify.pub)."""
    out_dir.mkdir(parents=True, exist_ok=True)
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()

    encryption: serialization.KeySerializationEncryption = (
        serialization.BestAvailableEncryption(passphrase)
        if passphrase is not None
        else serialization.NoEncryption()
    )
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=encryption,
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )

    priv_path = out_dir / "signing.key"
    pub_path = out_dir / "verify.pub"
    priv_path.write_bytes(priv_pem)
    priv_path.chmod(0o600)
    pub_path.write_bytes(pub_pem)
    return priv_path, pub_path


def load_private_key(path: Path, passphrase: bytes | None = None) -> Ed25519PrivateKey:
    """Load an Ed25519 private key from PKCS8 PEM."""
    key = serialization.load_pem_private_key(path.read_bytes(), password=passphrase)
    if not isinstance(key, Ed25519PrivateKey):
        raise TypeError(f"Expected Ed25519PrivateKey in {path}, got {type(key).__name__}")
    return key


def load_public_key(path: Path) -> Ed25519PublicKey:
    """Load an Ed25519 public key from SubjectPublicKeyInfo PEM."""
    key = serialization.load_pem_public_key(path.read_bytes())
    if not isinstance(key, Ed25519PublicKey):
        raise TypeError(f"Expected Ed25519PublicKey in {path}, got {type(key).__name__}")
    return key


def public_key_raw_hex(public_key: Ed25519PublicKey) -> str:
    """Return 32-byte raw public key as lowercase hex."""
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    ).hex()


def sign_sth(payload: STHPayload, private_key: Ed25519PrivateKey) -> SignedTreeHead:
    """Sign an STHPayload using Ed25519 with domain separation."""
    canon_bytes = payload.canonical_bytes()
    sth_hash = hashlib.sha256(canon_bytes).hexdigest()
    signature = private_key.sign(STH_SIGNING_DOMAIN + canon_bytes)
    pub_hex = public_key_raw_hex(private_key.public_key())
    return SignedTreeHead(
        payload=payload,
        sth_hash=sth_hash,
        signature_hex=signature.hex(),
        public_key_hex=pub_hex,
    )


def verify_sth_signature(sth: SignedTreeHead, public_key: Ed25519PublicKey) -> bool:
    """Verify STH hash, public key binding, and domain-separated Ed25519 signature."""
    canon_bytes = sth.payload.canonical_bytes()
    expected_sth_hash = hashlib.sha256(canon_bytes).hexdigest()
    if sth.sth_hash != expected_sth_hash:
        return False
    if sth.public_key_hex != public_key_raw_hex(public_key):
        return False
    try:
        sig = bytes.fromhex(sth.signature_hex)
    except ValueError:
        return False
    try:
        public_key.verify(sig, STH_SIGNING_DOMAIN + canon_bytes)
    except InvalidSignature:
        return False
    return True
