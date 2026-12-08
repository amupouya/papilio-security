import pytest
from cryptography.hazmat.primitives.asymmetric import ec

from papilio_security.crypto.hpke import (
    AEAD,
    KDF,
    KEM,
    HpkeBox,
    InvalidTag,
    Suite,
    X25519PrivateKey,
)

_INFO = b"papilio:exports:v1"
_REPORT = b"private report"


def test_default_hpke_packets_match_the_native_suite() -> None:
    recipient = X25519PrivateKey.generate()
    public_key = recipient.public_key()
    box = HpkeBox(info=_INFO)
    native = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)

    packet = box.encrypt(_REPORT, public_key)
    another = box.encrypt(_REPORT, public_key)
    enc_length = KEM.X25519.enc_length()
    assert packet[:enc_length] != another[:enc_length]
    assert native.decrypt(packet, recipient, info=_INFO) == _REPORT

    peer_packet = native.encrypt(_REPORT, public_key, info=_INFO)
    assert box.decrypt(peer_packet, recipient) == _REPORT


def test_opens_a_packet_from_an_independent_hpke_backend() -> None:
    # Test-only recipient key from RFC 9180 A.1.1. The packet was produced
    # by PyCryptodome 3.24.1 in Base mode with empty AAD, not by the RFC vector.
    raw_key = bytes.fromhex("4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8")
    recipient = X25519PrivateKey.from_private_bytes(raw_key)
    packet = bytes.fromhex(
        "40fbb2780467e3a2164111dbe6400e3eeb8dab1f06ee18ebcf8c2aa95dcf8e0edb"
        "784aee769419946bd0bbf954e6f79028396a70ab6fce245c1daa347c25"
    )

    assert HpkeBox(info=_INFO).decrypt(packet, recipient) == _REPORT


def test_uses_a_custom_suite_and_its_recipient_key_type() -> None:
    suite = Suite(KEM.P256, KDF.HKDF_SHA256, AEAD.CHACHA20_POLY1305)
    box = HpkeBox(suite=suite)
    curve = ec.SECP256R1()
    recipient = ec.generate_private_key(curve)
    public_key = recipient.public_key()

    packet = box.encrypt(_REPORT, public_key)
    assert suite.decrypt(packet, recipient) == _REPORT
    assert box.decrypt(packet, recipient) == _REPORT


def test_rejects_bad_packets_wrong_key_and_wrong_context() -> None:
    recipient = X25519PrivateKey.generate()
    public_key = recipient.public_key()
    wrong_key = X25519PrivateKey.generate()
    box = HpkeBox(info=_INFO)
    packet = box.encrypt(_REPORT, public_key)

    with pytest.raises(InvalidTag):
        box.decrypt(packet, wrong_key)
    wrong_context = HpkeBox(info=b"papilio:exports:v2")
    with pytest.raises(InvalidTag):
        wrong_context.decrypt(packet, recipient)

    tampered = packet[:-1] + bytes([packet[-1] ^ 1])
    for changed in (tampered, b""):
        with pytest.raises(InvalidTag):
            box.decrypt(changed, recipient)
