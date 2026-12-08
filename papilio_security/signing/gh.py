"""Verification for GitHub's X-Hub-Signature-256 webhook header."""

import re
from hmac import compare_digest, digest

__all__ = ["GitHubVerifier"]

_SIGNATURE = re.compile(r"sha256=([0-9a-fA-F]{64})")


class GitHubVerifier:
    """Verify GitHub webhook bodies with an application-supplied secret."""

    def __init__(self, secret: str | bytes) -> None:
        try:
            key = secret.encode("utf-8") if isinstance(secret, str) else secret
        except UnicodeEncodeError:
            key = b""
        if not key:
            raise ValueError("A nonempty UTF-8 string or bytes webhook secret is required.")
        self._key = key

    def verify(self, body: bytes, signature: str | None) -> bool:
        """Check the signature against the original request body."""
        if signature is None:
            return False
        match = _SIGNATURE.fullmatch(signature)
        if match is None:
            return False

        received = bytes.fromhex(match[1])
        expected = digest(self._key, body, "sha256")
        return compare_digest(expected, received)
