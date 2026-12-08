"""Single-message encryption to a recipient's public key in HPKE Base mode."""

from typing import TypeAlias

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.asymmetric import ec, mlkem
    from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
    from cryptography.hazmat.primitives.hpke import (
        AEAD,
        KDF,
        KEM,
        MLKEM768X25519PrivateKey,
        MLKEM768X25519PublicKey,
        MLKEM1024P384PrivateKey,
        MLKEM1024P384PublicKey,
        Suite,
    )
except ModuleNotFoundError as error:
    if error.name != "cryptography":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[hpke]' to use HPKE.",
        name=error.name,
    ) from error

__all__ = [
    "AEAD",
    "KDF",
    "KEM",
    "HpkeBox",
    "InvalidTag",
    "Suite",
    "X25519PrivateKey",
    "X25519PublicKey",
]

_PublicKey: TypeAlias = (
    X25519PublicKey
    | ec.EllipticCurvePublicKey
    | mlkem.MLKEM768PublicKey
    | mlkem.MLKEM1024PublicKey
    | MLKEM768X25519PublicKey
    | MLKEM1024P384PublicKey
)
_PrivateKey: TypeAlias = (
    X25519PrivateKey
    | ec.EllipticCurvePrivateKey
    | mlkem.MLKEM768PrivateKey
    | mlkem.MLKEM1024PrivateKey
    | MLKEM768X25519PrivateKey
    | MLKEM1024P384PrivateKey
)


class HpkeBox:
    """Use a native HPKE suite and an application-owned context."""

    def __init__(self, *, info: bytes | None = None, suite: Suite | None = None) -> None:
        if suite is None:
            suite = Suite(KEM.X25519, KDF.HKDF_SHA256, AEAD.AES_128_GCM)
        self._suite = suite
        self._info = info

    def encrypt(self, value: bytes, public_key: _PublicKey) -> bytes:
        """Return the native encapsulated key followed by the ciphertext."""
        return self._suite.encrypt(value, public_key, info=self._info)

    def decrypt(self, packet: bytes, private_key: _PrivateKey) -> bytes:
        """Authenticate and open a packet using the recipient's private key."""
        return self._suite.decrypt(packet, private_key, info=self._info)
