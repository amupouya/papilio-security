"""Verify Discord interaction requests with a trusted public key."""

from __future__ import annotations

from collections.abc import Callable
from time import time
from typing import TYPE_CHECKING

from ._time import fresh
from .ed import Ed25519Verifier

if TYPE_CHECKING:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

__all__ = ["DiscordVerifier"]


class DiscordVerifier:
    """Verify timestamped interactions sent to a Discord application's endpoint."""

    def __init__(
        self,
        public_key: str | bytes | Ed25519PublicKey,
        *,
        tolerance: int = 300,
        clock: Callable[[], float] = time,
    ) -> None:
        if tolerance <= 0:
            raise ValueError("Discord interaction tolerance must be positive.")
        if isinstance(public_key, str):
            public_key = bytes.fromhex(public_key)
        self._verifier = Ed25519Verifier(public_key)
        self._tolerance = tolerance
        self._clock = clock

    def verify(self, body: bytes, *, timestamp: str | None, signature: str | None) -> bool:
        """Check Discord's signature over the timestamp followed by the body."""
        if timestamp is None or signature is None or len(signature) != 128:
            return False
        if not fresh(timestamp, self._clock(), self._tolerance):
            return False
        try:
            decoded = bytes.fromhex(signature)
        except ValueError:
            return False
        message = timestamp.encode("ascii") + body
        return self._verifier.verify(message, decoded)
