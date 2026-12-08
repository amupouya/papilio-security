"""Purpose-bound opaque tokens with an application-owned verifier key."""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from hmac import digest
from secrets import compare_digest, token_bytes, token_urlsafe

from ._tokens import PresentedToken

__all__ = ["KeyedIssuedToken", "KeyedTokens", "KeyedVerifier"]

_FORMAT = re.compile(r"pt2\.([A-Za-z0-9_-]{22})\.[A-Za-z0-9_-]{43}")
_LENGTH = 70


@dataclass(frozen=True, slots=True)
class KeyedVerifier:
    """Persist the verifier and the identifier of its trusted HMAC key."""

    key_id: str
    digest: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class KeyedIssuedToken:
    """A credential for delivery and the metadata to store in its place."""

    id: str
    token: str = field(repr=False)
    verifier: KeyedVerifier = field(repr=False)


class KeyedTokens:
    """Issue with the active key and check only the key named by the stored verifier."""

    def __init__(
        self,
        key: bytes,
        *,
        purpose: str,
        key_id: str,
        previous_keys: Mapping[str, bytes] | None = None,
    ) -> None:
        if not purpose or "\0" in purpose:
            raise ValueError("A token purpose must be nonempty and contain no NUL.")
        prefix = b"papilio-security:opaque-token:hmac-sha256\0" + purpose.encode("utf-8") + b"\0"
        keys: dict[str, bytes] = dict(previous_keys) if previous_keys is not None else {}
        if key_id in keys:
            raise ValueError("The active token key ID cannot also be a previous key ID.")
        keys[key_id] = key
        prepared: dict[str, tuple[bytes, bytes]] = {}
        for identifier, material in keys.items():
            if not identifier or "\0" in identifier:
                raise ValueError("A token key ID must be nonempty and contain no NUL.")
            if len(material) < 32:
                raise ValueError("A token HMAC key must contain at least 32 bytes.")
            prepared[identifier] = (material, prefix + identifier.encode("utf-8") + b"\0")
        self._keys = prepared
        self._key_id = key_id
        self._active_key, self._active_prefix = prepared[key_id]

    @staticmethod
    def generate_key() -> bytes:
        """Generate a 256-bit verifier key for the application's key store."""
        return token_bytes(32)

    def issue(self) -> KeyedIssuedToken:
        """Issue a version-two token and the verifier to persist instead."""
        token_id = token_urlsafe(16)
        secret = token_urlsafe(32)
        token = f"pt2.{token_id}.{secret}"
        value = digest(self._active_key, self._active_prefix + token.encode("ascii"), "sha256")
        verifier = KeyedVerifier(self._key_id, value)
        return KeyedIssuedToken(token_id, token, verifier)

    def parse(self, token: str) -> PresentedToken | None:
        """Read a version-two token's nonsecret lookup ID."""
        if len(token) != _LENGTH:
            return None
        match = _FORMAT.fullmatch(token)
        if match is None:
            return None
        return PresentedToken(match[1], token)

    def matches(self, presented: PresentedToken, verifier: KeyedVerifier) -> bool:
        """Match a stored verifier without performing authorization or expiry checks."""
        material = self._keys.get(verifier.key_id)
        if material is None:
            return False
        key, prefix = material
        value = digest(key, prefix + presented.token.encode("ascii"), "sha256")
        return compare_digest(value, verifier.digest)
