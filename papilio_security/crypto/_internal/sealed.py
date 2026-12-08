"""Shared result type for authenticated encryption."""

from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class Sealed:
    """Store the nonce and native ciphertext, including its authentication tag."""

    nonce: bytes
    ciphertext: bytes
