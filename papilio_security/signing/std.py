"""Verify symmetric Standard Webhooks signatures, including GitLab signing tokens."""

import re
from base64 import b64decode, b64encode
from collections.abc import Callable
from hmac import compare_digest, new
from time import time

__all__ = ["StandardWebhookVerifier"]

_TIMESTAMP = re.compile(r"[0-9]{1,19}")


class StandardWebhookVerifier:
    """Verify v1 signatures with the current secret and any trusted previous secrets."""

    def __init__(
        self,
        secret: str | bytes,
        *,
        previous_secrets: tuple[str | bytes, ...] = (),
        tolerance: int = 300,
        clock: Callable[[], float] = time,
    ) -> None:
        if tolerance < 0:
            raise ValueError("Webhook tolerance must not be negative.")
        self._keys = tuple(_decode_secret(key) for key in (secret, *previous_secrets))
        self._tolerance = tolerance
        self._clock = clock

    def verify(
        self,
        body: bytes,
        *,
        message_id: str | None,
        timestamp: str | None,
        signature: str | None,
    ) -> bool:
        """Check the raw body and signed metadata without parsing the payload."""
        if not message_id or "." in message_id or not timestamp or not signature:
            return False
        if _TIMESTAMP.fullmatch(timestamp) is None:
            return False
        if abs(int(self._clock()) - int(timestamp)) > self._tolerance:
            return False

        try:
            prefix = f"{message_id}.{timestamp}.".encode("utf-8")
            signatures = signature.encode("ascii").split(b" ")
        except UnicodeEncodeError:
            return False

        for key in self._keys:
            expected = _signature(key, prefix, body)
            if any(compare_digest(expected, received) for received in signatures):
                return True
        return False


def _decode_secret(secret: str | bytes) -> bytes:
    if isinstance(secret, bytes):
        key = secret
    elif secret.startswith("whsec_"):
        encoded = secret.removeprefix("whsec_")
        try:
            key = b64decode(encoded + "=" * (-len(encoded) % 4), validate=True)
        except ValueError:
            key = b""
    else:
        key = b""

    if not 24 <= len(key) <= 64:
        raise ValueError("Use a whsec_ signing token or a 24–64 byte webhook key.")
    return key


def _signature(key: bytes, prefix: bytes, body: bytes) -> bytes:
    mac = new(key, prefix, "sha256")
    mac.update(body)
    digest = mac.digest()
    return b"v1," + b64encode(digest)
