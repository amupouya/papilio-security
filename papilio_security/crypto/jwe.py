"""Compact JWE with an application-owned AES key-encryption key."""

from secrets import token_bytes
from typing import Literal

try:
    from joserfc.errors import DecodeError as InvalidJwe
    from joserfc.errors import JoseError
    from joserfc.jwe import JWERegistry, decrypt_compact, encrypt_compact
    from joserfc.jwk import OctKey
except ModuleNotFoundError as error:
    if error.name != "joserfc":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[jwe]' to use compact JWE.",
        name=error.name,
    ) from error

__all__ = ["InvalidJwe", "JweBox"]

_Wrap = Literal["A128KW", "A192KW", "A256KW"]
_Cipher = Literal["A128GCM", "A192GCM", "A256GCM"]
_KEY_BYTES: dict[_Wrap, int] = {"A128KW": 16, "A192KW": 24, "A256KW": 32}


class JweBox:
    """Encrypt compact JWE using one explicitly configured AES-KW and GCM profile."""

    def __init__(
        self,
        key: bytes,
        *,
        alg: _Wrap = "A256KW",
        enc: _Cipher = "A256GCM",
        max_size: int = 48 * 1024,
    ) -> None:
        key_size = _KEY_BYTES[alg]
        if len(key) != key_size:
            raise ValueError(f"{alg} requires a {key_size}-byte wrapping key.")
        if max_size < 0:
            raise ValueError("max_size must not be negative.")

        self._key = OctKey.import_key(key, {"alg": alg})
        self._header = {"alg": alg, "enc": enc}
        self._registry = JWERegistry(algorithms=(alg, enc))
        self._registry.max_ciphertext_length = (max_size * 4 + 2) // 3
        self._max_size = max_size

    @staticmethod
    def generate_key(alg: _Wrap = "A256KW") -> bytes:
        """Generate a raw AES wrapping key for the selected JWE algorithm."""
        return token_bytes(_KEY_BYTES[alg])

    def encrypt(self, value: bytes) -> str:
        """Return the standard compact JWE with a fresh content-encryption key."""
        if len(value) > self._max_size:
            raise ValueError(f"JWE plaintext exceeds {self._max_size} bytes.")
        return encrypt_compact(self._header, value, self._key, registry=self._registry)

    def decrypt(self, token: str | bytes) -> bytes:
        """Authenticate and open compact JWE with this box's profile and key."""
        try:
            result = decrypt_compact(token, self._key, registry=self._registry)
        except (JoseError, TypeError, ValueError):
            raise InvalidJwe("Invalid or unauthenticated compact JWE.") from None
        value = result.plaintext
        if value is None:
            raise InvalidJwe("No authenticated JWE payload.")
        return value
