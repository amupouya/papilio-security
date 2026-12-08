"""Wrap key material with native AES-KW or AES-KWP."""

from secrets import token_bytes
from typing import Literal

try:
    from cryptography.hazmat.primitives.keywrap import (
        InvalidUnwrap,
        aes_key_unwrap,
        aes_key_unwrap_with_padding,
        aes_key_wrap,
        aes_key_wrap_with_padding,
    )
except ModuleNotFoundError as error:
    if error.name != "cryptography":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[wrap]' to use AES key wrapping.",
        name=error.name,
    ) from error

__all__ = ["AesKeyWrap", "InvalidUnwrap"]


class AesKeyWrap:
    """Keep the caller's wrapping key and a fixed KW or KWP format."""

    def __init__(self, key: bytes, *, padded: bool = False) -> None:
        if len(key) not in (16, 24, 32):
            raise ValueError("An AES wrapping key must be 16, 24 or 32 bytes.")
        self._key = key
        self._wrap = aes_key_wrap_with_padding if padded else aes_key_wrap
        self._unwrap = aes_key_unwrap_with_padding if padded else aes_key_unwrap

    @staticmethod
    def generate_key(bit_length: Literal[128, 192, 256] = 256) -> bytes:
        """Generate a wrapping key for either format."""
        if bit_length not in (128, 192, 256):
            raise ValueError("An AES wrapping key must be 128, 192 or 256 bits.")
        return token_bytes(bit_length // 8)

    def wrap(self, key: bytes) -> bytes:
        """Protect key material in the configured native wire format."""
        return self._wrap(self._key, key)

    def unwrap(self, wrapped: bytes) -> bytes:
        """Check the wrapped key's integrity before returning its bytes."""
        return self._unwrap(self._key, wrapped)
