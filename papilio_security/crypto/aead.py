"""Authenticated AES-GCM, AES-GCM-SIV and ChaCha20-Poly1305."""

from collections.abc import Callable
from secrets import token_bytes
from typing import Literal

from ._internal.sealed import Sealed

try:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305
except ModuleNotFoundError as error:
    if error.name != "cryptography":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[aead]' to use AES-GCM, AES-GCM-SIV or ChaCha20-Poly1305.",
        name=error.name,
    ) from error

__all__ = ["AesGcmBox", "AesGcmSivBox", "ChaChaBox", "InvalidTag", "Sealed"]

_NONCE_LENGTH = 12


def _random_nonce() -> bytes:
    return token_bytes(_NONCE_LENGTH)


class _Box:
    def __init__(
        self, cipher: AESGCM | AESGCMSIV | ChaCha20Poly1305, nonce_source: Callable[[], bytes]
    ) -> None:
        self._cipher = cipher
        self._nonce_source = nonce_source

    def encrypt(self, value: bytes, *, aad: bytes | None = None) -> Sealed:
        """Encrypt bytes and authenticate any caller-supplied context."""
        nonce = self._nonce_source()
        if len(nonce) != _NONCE_LENGTH:
            raise ValueError("The nonce source must return 12 bytes.")
        ciphertext = self._cipher.encrypt(nonce, value, aad)
        return Sealed(nonce=nonce, ciphertext=ciphertext)

    def decrypt(self, sealed: Sealed, *, aad: bytes | None = None) -> bytes:
        """Authenticate the ciphertext and context before returning plaintext."""
        if len(sealed.nonce) != _NONCE_LENGTH:
            raise InvalidTag
        return self._cipher.decrypt(sealed.nonce, sealed.ciphertext, aad)


class AesGcmBox(_Box):
    """Use AES-GCM with random 96-bit nonces or an application-owned source."""

    def __init__(self, key: bytes, *, nonce_source: Callable[[], bytes] = _random_nonce) -> None:
        cipher = AESGCM(key)
        super().__init__(cipher, nonce_source)

    @staticmethod
    def generate_key(bit_length: Literal[128, 192, 256] = 256) -> bytes:
        """Generate an AES-GCM key with the selected size."""
        return AESGCM.generate_key(bit_length)


class AesGcmSivBox(_Box):
    """Use AES-GCM-SIV with fresh random nonces or an application-owned source."""

    def __init__(self, key: bytes, *, nonce_source: Callable[[], bytes] = _random_nonce) -> None:
        cipher = AESGCMSIV(key)
        super().__init__(cipher, nonce_source)

    @staticmethod
    def generate_key(bit_length: Literal[128, 192, 256] = 256) -> bytes:
        """Generate an AES-GCM-SIV key with the selected size."""
        return AESGCMSIV.generate_key(bit_length)


class ChaChaBox(_Box):
    """Use ChaCha20-Poly1305 with a nonce source that never repeats under this key."""

    def __init__(self, key: bytes, *, nonce_source: Callable[[], bytes]) -> None:
        cipher = ChaCha20Poly1305(key)
        super().__init__(cipher, nonce_source)

    @staticmethod
    def generate_key() -> bytes:
        """Generate a 256-bit ChaCha20-Poly1305 key."""
        return ChaCha20Poly1305.generate_key()
