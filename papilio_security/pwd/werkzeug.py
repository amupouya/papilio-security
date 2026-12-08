"""Verify existing Werkzeug scrypt and PBKDF2 hashes."""

from pwdlib.exceptions import HashVerificationError
from pwdlib.hashers.base import ensure_str

from ._legacy import VerifyOnly

try:
    from werkzeug.security import check_password_hash
except ModuleNotFoundError as error:
    if error.name != "werkzeug":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[passwords-werkzeug]' to use Werkzeug."
    ) from error


class WerkzeugLegacy(VerifyOnly):
    """Use Werkzeug to verify hashes for migration to Argon2id."""

    @classmethod
    def identify(cls, hash: str | bytes) -> bool:
        if isinstance(hash, bytes):
            return hash.startswith((b"scrypt:", b"pbkdf2:"))
        return hash.startswith(("scrypt:", "pbkdf2:"))

    def verify(self, password: str | bytes, hash: str | bytes) -> bool:
        try:
            return check_password_hash(ensure_str(hash), ensure_str(password))
        except (ValueError, OverflowError):
            raise HashVerificationError from None


__all__ = ["WerkzeugLegacy"]
