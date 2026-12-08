from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from papilio_security.signing.discord import DiscordVerifier
from papilio_security.signing.ed import Ed25519Verifier


def test_verifies_ed25519_vector_from_rfc_8032() -> None:
    public_key = bytes.fromhex("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
    signature = bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
        "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )
    verifier = Ed25519Verifier(public_key)

    assert verifier.verify(b"", signature)
    assert not verifier.verify(b"x", signature)
    assert not verifier.verify(b"", signature[:-1])


def test_discord_checks_signed_interactions_and_age() -> None:
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key()
    raw = b'{"type":1}'
    timestamp = "1800000000"
    signature = private_key.sign(timestamp.encode("ascii") + raw).hex()
    verifier = DiscordVerifier(public_key.public_bytes_raw().hex(), clock=lambda: 1800000000)
    stale = DiscordVerifier(public_key, tolerance=5, clock=lambda: 1800000006)

    assert verifier.verify(raw, timestamp=timestamp, signature=signature)
    assert not verifier.verify(raw + b" ", timestamp=timestamp, signature=signature)
    assert not verifier.verify(raw, timestamp="1800000001", signature=signature)
    assert not verifier.verify(raw, timestamp=timestamp, signature="z" * 128)
    assert not verifier.verify(raw, timestamp=timestamp, signature=None)
    assert not stale.verify(raw, timestamp=timestamp, signature=signature)
