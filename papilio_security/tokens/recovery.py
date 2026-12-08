"""Single-use recovery codes with keyed or password-hashed verifiers."""

from __future__ import annotations

import re
from base64 import b32encode
from dataclasses import dataclass, field
from hmac import digest
from secrets import compare_digest, token_bytes
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from ..pwd import Passwords

__all__ = ["HashedRecoveryCodes", "IssuedHashedRecoveryCode", "IssuedRecoveryCode", "RecoveryCodes"]

_FORMAT = re.compile(r"[A-Z2-7]+")
_PREFIX = b"papilio-security:recovery-code\0"


@dataclass(frozen=True, slots=True)
class IssuedRecoveryCode:
    """A human-enterable code and the verifier to store in its place."""

    code: str = field(repr=False)
    verifier: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class IssuedHashedRecoveryCode:
    """A recovery code and its salted password hash."""

    code: str = field(repr=False)
    verifier: str = field(repr=False)


class _CodeFormat:
    def __init__(self, entropy_bytes: int, previous: tuple[int, ...] = ()) -> None:
        self._entropy_bytes = entropy_bytes
        self._lengths = frozenset((size * 8 + 4) // 5 for size in (entropy_bytes, *previous))
        longest = max(self._lengths)
        self._max_length = longest + (longest - 1) // 4

    def generate(self) -> tuple[str, str]:
        material = token_bytes(self._entropy_bytes)
        encoded = b32encode(material)
        raw = encoded.decode("ascii").rstrip("=")
        code = "-".join(raw[index : index + 4] for index in range(0, len(raw), 4))
        return code, raw

    def normalize(self, code: str) -> str | None:
        if len(code) > self._max_length or not code.isascii():
            return None
        raw = code.replace("-", "").upper()
        if len(raw) not in self._lengths or _FORMAT.fullmatch(raw) is None:
            return None
        return raw


class RecoveryCodes:
    """Issue at least 112 bits of recovery material with keyed lookup."""

    def __init__(
        self,
        key: bytes,
        *,
        entropy_bytes: int = 15,
        previous_entropy_bytes: tuple[int, ...] = (),
    ) -> None:
        if len(key) < 32:
            raise ValueError("A recovery code HMAC key must contain at least 32 bytes.")
        if entropy_bytes < 14:
            raise ValueError("Keyed recovery codes require at least 112 bits.")
        if any(size < 14 and size != 10 for size in previous_entropy_bytes):
            raise ValueError("Only the original 80-bit profile can migrate from below 112 bits.")
        self._key = key
        self._format = _CodeFormat(entropy_bytes, previous_entropy_bytes)

    @staticmethod
    def generate_key() -> bytes:
        """Generate a 256-bit verifier key for the application's key store."""
        return token_bytes(32)

    def issue(self) -> IssuedRecoveryCode:
        """Issue a grouped code and its deterministic keyed verifier."""
        code, raw = self._format.generate()
        encoded = raw.encode("ascii")
        value = self._digest(encoded)
        return IssuedRecoveryCode(code, value)

    def verifier_for(self, code: str) -> bytes | None:
        """Compute a verifier for lookup, accepting case and separator variants."""
        normalized = self._format.normalize(code)
        if normalized is None:
            return None
        raw = normalized.encode("ascii")
        return self._digest(raw)

    def matches(self, code: str, verifier: bytes) -> bool:
        """Check a stored verifier without consuming the code."""
        expected = self.verifier_for(code)
        return expected is not None and compare_digest(expected, verifier)

    def _digest(self, encoded: bytes) -> bytes:
        return digest(self._key, _PREFIX + encoded, "sha256")


class HashedRecoveryCodes:
    """Use a caller-owned password hasher for shorter, salted recovery codes."""

    def __init__(self, passwords: Passwords, *, entropy_bytes: int = 10) -> None:
        if entropy_bytes < 8:
            raise ValueError("Saved recovery codes require at least 64 bits.")
        self._passwords = passwords
        self._format = _CodeFormat(entropy_bytes)

    def issue(self) -> IssuedHashedRecoveryCode:
        """Issue a grouped code with a fresh salted password hash."""
        code, raw = self._format.generate()
        value = self._passwords.hash(raw)
        return IssuedHashedRecoveryCode(code, value)

    def matches(self, code: str, verifier: str) -> bool:
        """Verify the code against an account-scoped hash without consuming it."""
        raw = self._format.normalize(code)
        return raw is not None and self._passwords.verify(raw, verifier)
