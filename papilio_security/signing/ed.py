"""Verify Ed25519 signatures with a trusted public key."""

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
except ModuleNotFoundError as error:
    if error.name != "cryptography":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[ed]' to verify Ed25519 signatures.",
        name=error.name,
    ) from error

__all__ = ["Ed25519Verifier"]


class Ed25519Verifier:
    """Use a native key or its raw 32-byte public representation."""

    def __init__(self, public_key: Ed25519PublicKey | bytes) -> None:
        self._key = (
            Ed25519PublicKey.from_public_bytes(public_key)
            if isinstance(public_key, bytes)
            else public_key
        )

    def verify(self, body: bytes, signature: bytes) -> bool:
        """Verify a detached binary signature against the exact given bytes."""
        try:
            self._key.verify(signature, body)
        except InvalidSignature:
            return False
        return True
