"""Verify HMAC digests for application-defined messages."""

from hmac import compare_digest, digest
from typing import Literal

__all__ = ["HMACVerifier"]


class HMACVerifier:
    """Match full binary digests using an algorithm selected at startup."""

    def __init__(
        self,
        key: bytes,
        *,
        algorithm: Literal["sha224", "sha256", "sha384", "sha512"] = "sha256",
    ) -> None:
        if not key:
            raise ValueError("An HMAC key must not be empty.")
        if algorithm not in ("sha224", "sha256", "sha384", "sha512"):
            raise ValueError("Select an HMAC SHA-2 algorithm.")
        self._key = key
        self._algorithm = algorithm

    def verify(self, body: bytes, signature: bytes) -> bool:
        """Check the supplied digest against the exact given bytes."""
        expected = digest(self._key, body, self._algorithm)
        return compare_digest(expected, signature)
