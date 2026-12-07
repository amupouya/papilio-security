try:
    from pwdlib import PasswordHash
    from pwdlib.exceptions import HasherNotAvailable, HashVerificationError, UnknownHashError
    from pwdlib.hashers.argon2 import Argon2Hasher
except ModuleNotFoundError as error:
    if error.name != "pwdlib":
        raise
    raise ModuleNotFoundError("Install 'papilio-security[passwords]' to use passwords.") from error


class PasswordVerificationError(ValueError):
    """The stored hash could not be verified by the configured hashers."""


class Passwords:
    """Hash with Argon2id by default and optionally verify legacy bcrypt."""

    def __init__(
        self,
        *,
        argon2: Argon2Hasher | None = None,
        legacy_bcrypt: bool = False,
    ) -> None:
        primary = argon2 if argon2 is not None else Argon2Hasher()
        if legacy_bcrypt:
            try:
                from pwdlib.hashers.bcrypt import BcryptHasher
            except HasherNotAvailable as error:
                raise ImportError(
                    "Install 'papilio-security[passwords-bcrypt]' to verify bcrypt hashes."
                ) from error

            self._backend = PasswordHash((primary, BcryptHasher()))
        else:
            self._backend = PasswordHash((primary,))

    def hash(self, password: str | bytes) -> str:
        """Hash a password with a fresh salt."""
        return self._backend.hash(password)

    def verify(self, password: str | bytes, stored_hash: str | bytes) -> bool:
        """Check a password without generating a replacement hash."""
        try:
            return self._backend.verify(password, stored_hash)
        except (UnknownHashError, HashVerificationError, UnicodeError):
            # The native exception can retain the stored hash.
            pass
        raise PasswordVerificationError("Could not verify the stored password hash.")

    def verify_and_update(
        self, password: str | bytes, stored_hash: str | bytes
    ) -> tuple[bool, str | None]:
        """Check a password and return a replacement hash when it needs upgrading."""
        try:
            return self._backend.verify_and_update(password, stored_hash)
        except (UnknownHashError, HashVerificationError, UnicodeError):
            pass
        raise PasswordVerificationError("Could not verify the stored password hash.")
