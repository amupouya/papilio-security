"""Verify existing Django scrypt and PBKDF2 hashes."""

from pwdlib.exceptions import HashVerificationError
from pwdlib.hashers.base import ensure_str

from ._legacy import VerifyOnly

try:
    from django.contrib.auth.hashers import (
        BasePasswordHasher,
        PBKDF2PasswordHasher,
        PBKDF2SHA1PasswordHasher,
        ScryptPasswordHasher,
    )
except ModuleNotFoundError as error:
    if error.name != "django":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[passwords-django]' to use Django."
    ) from error

_HASHERS: dict[str, BasePasswordHasher] = {
    "pbkdf2_sha256": PBKDF2PasswordHasher(),
    "pbkdf2_sha1": PBKDF2SHA1PasswordHasher(),
    "scrypt": ScryptPasswordHasher(),
}
_METHOD_BYTES = frozenset(method.encode("ascii") for method in _HASHERS)


class DjangoLegacy(VerifyOnly):
    """Use Django's hashers without configuring a Django application."""

    @classmethod
    def identify(cls, hash: str | bytes) -> bool:
        if isinstance(hash, bytes):
            return hash.partition(b"$")[0] in _METHOD_BYTES
        return hash.partition("$")[0] in _HASHERS

    def verify(self, password: str | bytes, hash: str | bytes) -> bool:
        try:
            encoded = ensure_str(hash)
            hasher = _HASHERS[encoded.partition("$")[0]]
            return hasher.verify(ensure_str(password), encoded)
        except (KeyError, ValueError, OverflowError):
            raise HashVerificationError from None


__all__ = ["DjangoLegacy"]
