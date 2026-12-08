"""Encrypt, decrypt and rotate native Fernet tokens."""

try:
    from cryptography.fernet import Fernet, InvalidToken, MultiFernet
except ModuleNotFoundError as error:
    if error.name != "cryptography":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[fernet]' to use Fernet encryption.",
        name=error.name,
    ) from error

__all__ = ["FernetBox", "InvalidToken"]


class FernetBox:
    """Write with the active key and read with any explicitly trusted key."""

    def __init__(
        self,
        key: str | bytes,
        *,
        previous_keys: tuple[str | bytes, ...] = (),
    ) -> None:
        keys = (key, *previous_keys)
        self._box = MultiFernet([Fernet(item) for item in keys])

    @staticmethod
    def generate_key() -> bytes:
        """Generate a Fernet key for storage in the caller's key source."""
        return Fernet.generate_key()

    def encrypt(self, value: bytes) -> bytes:
        """Encrypt bytes to a standard Fernet token with the active key."""
        return self._box.encrypt(value)

    def decrypt(self, token: bytes | str, *, ttl: int | None = None) -> bytes:
        """Read a Fernet token, optionally checking its age in seconds."""
        return self._box.decrypt(token, ttl=ttl)

    def rotate(self, token: bytes | str) -> bytes:
        """Re-encrypt a token with the active key and preserve its timestamp."""
        return self._box.rotate(token)
