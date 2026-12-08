"""Native RFC 5297 AES-SIV with ordered associated data."""

from typing import Literal

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESSIV
except ModuleNotFoundError as error:
    if error.name != "cryptography":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[siv]' to use AES-SIV.",
        name=error.name,
    ) from error

__all__ = ["AesSivBox", "InvalidTag"]


class AesSivBox:
    """Preserve native AES-SIV and the caller's ordered context."""

    def __init__(self, key: bytes) -> None:
        self._cipher = AESSIV(key)

    @staticmethod
    def generate_key(bit_length: Literal[256, 384, 512] = 512) -> bytes:
        """Generate a key containing both AES-SIV subkeys."""
        return AESSIV.generate_key(bit_length)

    def encrypt(self, value: bytes, *, aad: list[bytes] | None = None) -> bytes:
        """Encrypt bytes to native SIV plus ciphertext, with no implicit nonce."""
        return self._cipher.encrypt(value, aad)

    def decrypt(self, ciphertext: bytes, *, aad: list[bytes] | None = None) -> bytes:
        """Authenticate ciphertext and context before returning plaintext."""
        return self._cipher.decrypt(ciphertext, aad)
