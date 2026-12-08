"""Verify Slack request signatures with the official SDK."""

from collections.abc import Callable
from hmac import compare_digest
from time import time

try:
    from slack_sdk.signature import SignatureVerifier
except ModuleNotFoundError as error:
    if error.name != "slack_sdk":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[slack]' to verify Slack requests.",
        name=error.name,
    ) from error

from ._time import fresh

__all__ = ["SlackVerifier"]


class SlackVerifier:
    """Verify Slack's timestamp and v0 signature against the raw body."""

    def __init__(
        self,
        secret: str,
        *,
        tolerance: int = 300,
        clock: Callable[[], float] = time,
    ) -> None:
        if tolerance <= 0:
            raise ValueError("Slack request tolerance must be positive.")
        self._verifier = SignatureVerifier(signing_secret=secret)
        self._tolerance = tolerance
        self._clock = clock

    def verify(self, body: bytes, *, timestamp: str | None, signature: str | None) -> bool:
        """Check the original body and Slack signature headers."""
        if timestamp is None or not signature or not signature.isascii():
            return False
        if not fresh(timestamp, self._clock(), self._tolerance):
            return False
        try:
            expected = self._verifier.generate_signature(timestamp=timestamp, body=body)
        except UnicodeError:
            return False
        return expected is not None and compare_digest(expected, signature)
