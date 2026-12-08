"""Authenticated XChaCha20-Poly1305 for application data."""

from collections.abc import Callable
from secrets import token_bytes

from ._internal.sealed import Sealed

try:
    from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_ABYTES as _TAG_SIZE
    from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt as _decrypt
    from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as _encrypt
    from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_KEYBYTES as _KEY_SIZE
    from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_NPUBBYTES as _NONCE_SIZE
    from nacl.exceptions import CryptoError
except ModuleNotFoundError as error:
    if error.name != "nacl":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[xchacha]' to use XChaCha20-Poly1305.",
        name=error.name,
    ) from error

__all__ = ["CryptoError", "Sealed", "XChaChaBox"]


def _random_nonce() -> bytes:
    return token_bytes(_NONCE_SIZE)


class XChaChaBox:
    """Use XChaCha20-Poly1305 with random 192-bit nonces or a unique nonce source."""

    def __init__(self, key: bytes, *, nonce_source: Callable[[], bytes] = _random_nonce) -> None:
        if len(key) != _KEY_SIZE:
            raise ValueError(f"The key must be {_KEY_SIZE} bytes.")
        self._key = key
        self._nonce_source = nonce_source

    @staticmethod
    def generate_key() -> bytes:
        """Generate a 256-bit XChaCha20-Poly1305 key."""
        return token_bytes(_KEY_SIZE)

    def encrypt(self, value: bytes, *, aad: bytes | None = None) -> Sealed:
        """Encrypt bytes and authenticate any caller-supplied context."""
        nonce = self._nonce_source()
        if len(nonce) != _NONCE_SIZE:
            raise ValueError(f"The nonce source must return {_NONCE_SIZE} bytes.")
        ciphertext = _encrypt(value, aad, nonce, self._key)
        return Sealed(nonce=nonce, ciphertext=ciphertext)

    def decrypt(self, sealed: Sealed, *, aad: bytes | None = None) -> bytes:
        """Authenticate the ciphertext and context before returning plaintext."""
        if len(sealed.nonce) != _NONCE_SIZE or len(sealed.ciphertext) < _TAG_SIZE:
            raise CryptoError("Decryption failed.")
        return _decrypt(sealed.ciphertext, aad, sealed.nonce, self._key)
