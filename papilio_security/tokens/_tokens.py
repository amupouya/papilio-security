import re
from dataclasses import dataclass, field
from hashlib import sha256
from secrets import compare_digest, token_urlsafe

_TOKEN_LENGTH = 70
_FORMAT = re.compile(r"pt1\.([A-Za-z0-9_-]{22})\.[A-Za-z0-9_-]{43}")


@dataclass(frozen=True, slots=True)
class IssuedToken:
    """A credential for delivery and the metadata to store in its place."""

    id: str
    token: str = field(repr=False)
    verifier: bytes = field(repr=False)


@dataclass(frozen=True, slots=True)
class PresentedToken:
    """A parsed credential with its public lookup ID."""

    id: str
    token: str = field(repr=False)


class Tokens:
    """Issue and match credentials for one trusted application purpose."""

    def __init__(self, *, purpose: str) -> None:
        if not purpose or "\0" in purpose:
            raise ValueError("A token purpose must be nonempty and contain no NUL.")
        self._prefix = b"papilio-security:opaque-token\0" + purpose.encode("utf-8") + b"\0"

    def issue(self) -> IssuedToken:
        """Create a URL-safe token with a 128-bit ID and a 256-bit secret."""
        token_id = token_urlsafe(16)
        secret = token_urlsafe(32)
        token = f"pt1.{token_id}.{secret}"
        verifier = self._digest(token)
        return IssuedToken(token_id, token, verifier)

    def parse(self, token: str) -> PresentedToken | None:
        """Read the public ID, rejecting invalid input without decoding it."""
        if len(token) != _TOKEN_LENGTH:
            return None
        match = _FORMAT.fullmatch(token)
        if match is None:
            return None
        return PresentedToken(match[1], token)

    def matches(self, presented: PresentedToken, verifier: bytes) -> bool:
        """Match a verifier without checking expiry, ownership, or revocation."""
        digest = self._digest(presented.token)
        return compare_digest(digest, verifier)

    def _digest(self, token: str) -> bytes:
        return sha256(self._prefix + token.encode("ascii")).digest()
