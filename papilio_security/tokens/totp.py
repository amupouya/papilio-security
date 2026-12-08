"""Time-based OTP enrollment and replay-aware verification."""

from hashlib import sha1, sha256, sha512
from secrets import compare_digest
from time import time
from typing import Literal

try:
    from pyotp import random_base32
    from pyotp.totp import TOTP
except ModuleNotFoundError as error:
    if error.name != "pyotp":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[totp]' to use time-based OTP.",
        name=error.name,
    ) from error

__all__ = ["Totp"]

_HASHES = {"sha1": sha1, "sha256": sha256, "sha512": sha512}


class Totp:
    """Match authenticator codes and identify the counter to consume."""

    def __init__(
        self,
        secret: str,
        *,
        digits: Literal[6, 7, 8] = 6,
        period: int = 30,
        algorithm: Literal["sha1", "sha256", "sha512"] = "sha1",
        window: int = 0,
    ) -> None:
        if period <= 0 or window < 0:
            raise ValueError("TOTP needs a positive period and a nonnegative window.")
        if digits not in (6, 7, 8):
            raise ValueError("TOTP codes must use six, seven or eight digits.")
        self._native = TOTP(secret, digits=digits, interval=period, digest=_HASHES[algorithm])
        if len(self._native.byte_secret()) < 16:
            raise ValueError("A TOTP secret must contain at least 128 bits.")
        self._digits = digits
        self._period = period
        self._window = window

    @staticmethod
    def generate_secret() -> str:
        """Generate a 160-bit Base32 authenticator secret."""
        return random_base32()

    def provisioning_uri(self, account: str, *, issuer: str) -> str:
        """Build the native enrollment URI for an authenticator."""
        return self._native.provisioning_uri(account, issuer_name=issuer)

    def match(self, code: str, *, at: int | None = None) -> int | None:
        """Find the newest matching counter without consuming it."""
        if len(code) != self._digits or not code.isascii() or not code.isdecimal():
            return None
        timestamp = int(time()) if at is None else at
        if timestamp < 0:
            raise ValueError("A TOTP timestamp cannot precede the Unix epoch.")
        counter = timestamp // self._period
        oldest = max(0, counter - self._window)
        for candidate in range(counter + self._window, oldest - 1, -1):
            expected = self._native.generate_otp(candidate)
            if compare_digest(code, expected):
                return candidate
        return None
