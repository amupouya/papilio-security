from pwdlib.exceptions import HashGenerationError


class VerifyOnly:
    """Complete pwdlib's contract without writing a legacy hash."""

    def hash(self, password: str | bytes, *, salt: bytes | None = None) -> str:
        raise HashGenerationError

    def check_needs_rehash(self, hash: str | bytes) -> bool:
        return True
