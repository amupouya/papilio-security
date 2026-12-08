"""Single-use recovery code material and keyed verifiers."""

import re
from base64 import b32encode
from dataclasses import dataclass, field
from hmac import digest
from secrets import compare_digest, token_bytes

__all__ = ["IssuedRecoveryCode", "RecoveryCodes"]

_FORMAT = re.compile(r"[A-Z2-7]{16}")
_PREFIX = b"papilio-security:recovery-code\0"


@dataclass(frozen=True, slots=True)
class IssuedRecoveryCode:
    """A human-enterable code and the verifier to store in its place."""

    code: str = field(repr=False)
    verifier: bytes = field(repr=False)


class RecoveryCodes:
    """Issue high-entropy recovery codes without owning account state."""

    def __init__(self, key: bytes) -> None:
        if len(key) < 32:
            raise ValueError("A recovery code HMAC key must contain at least 32 bytes.")
        self._key = key

    @staticmethod
    def generate_key() -> bytes:
        """Generate a 256-bit verifier key for the application's key store."""
        return token_bytes(32)

    def issue(self) -> IssuedRecoveryCode:
        """Issue an 80-bit code in four groups and return its verifier."""
        material = token_bytes(10)
        encoded = b32encode(material)
        raw = encoded.decode("ascii")
        code = "-".join((raw[:4], raw[4:8], raw[8:12], raw[12:]))
        value = self._digest(encoded)
        return IssuedRecoveryCode(code, value)

    def verifier_for(self, code: str) -> bytes | None:
        """Compute a verifier for lookup, accepting case and separator variants."""
        if not 16 <= len(code) <= 19 or not code.isascii():
            return None
        normalized = code.replace("-", "").upper()
        if _FORMAT.fullmatch(normalized) is None:
            return None
        raw = normalized.encode("ascii")
        return self._digest(raw)

    def matches(self, code: str, verifier: bytes) -> bool:
        """Check a stored verifier without consuming the code."""
        expected = self.verifier_for(code)
        return expected is not None and compare_digest(expected, verifier)

    def _digest(self, encoded: bytes) -> bytes:
        return digest(self._key, _PREFIX + encoded, "sha256")
