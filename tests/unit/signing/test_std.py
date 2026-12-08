from base64 import b64encode

import pytest

from papilio_security.signing.std import StandardWebhookVerifier

_KEY = bytes(range(32))
_OLD_KEY = bytes(range(32, 64))
_BODY = b'{"object_kind":"push"}'
_ID = "gitlab-demo"
_TIMESTAMP = "1800000000"
# Produced independently with Standard Webhooks 1.4.2 Webhook.sign().
_SIGNATURE = "v1,izhcNR+Gu379F+6cMluiK+CO77g9FTvPy75wFdpDsWE="
_OLD_SIGNATURE = "v1,zfOXJDS1Fo0YIb4dWPQtXlS+53HkjVO/Zosfm1IyuXo="


def test_matches_gitlab_wire_format_and_rejects_modified_metadata() -> None:
    encoded = b64encode(_KEY).decode("ascii").rstrip("=")
    verifier = StandardWebhookVerifier(f"whsec_{encoded}", clock=lambda: 1800000001)

    assert verifier.verify(_BODY, message_id=_ID, timestamp=_TIMESTAMP, signature=_SIGNATURE)
    assert not verifier.verify(
        _BODY + b" ", message_id=_ID, timestamp=_TIMESTAMP, signature=_SIGNATURE
    )
    assert not verifier.verify(
        _BODY, message_id="other-delivery", timestamp=_TIMESTAMP, signature=_SIGNATURE
    )
    assert not verifier.verify(_BODY, message_id=_ID, timestamp="1800000001", signature=_SIGNATURE)


def test_rotation_accepts_previous_secrets_only_if_configured() -> None:
    rotating = StandardWebhookVerifier(_KEY, previous_secrets=(_OLD_KEY,), clock=lambda: 1800000000)
    current = StandardWebhookVerifier(_KEY, clock=lambda: 1800000000)
    signatures = f"{_OLD_SIGNATURE} {_SIGNATURE}"

    assert rotating.verify(_BODY, message_id=_ID, timestamp=_TIMESTAMP, signature=_OLD_SIGNATURE)
    assert current.verify(_BODY, message_id=_ID, timestamp=_TIMESTAMP, signature=signatures)
    assert not current.verify(_BODY, message_id=_ID, timestamp=_TIMESTAMP, signature=_OLD_SIGNATURE)


@pytest.mark.parametrize(
    ("now", "accepted"),
    [(1799999994, False), (1799999995, True), (1800000005, True), (1800000006, False)],
)
def test_configured_window_applies_to_old_and_future_deliveries(now: int, accepted: bool) -> None:
    verifier = StandardWebhookVerifier(_KEY, tolerance=5, clock=lambda: now)

    assert (
        verifier.verify(_BODY, message_id=_ID, timestamp=_TIMESTAMP, signature=_SIGNATURE)
        is accepted
    )


@pytest.mark.parametrize(
    ("message_id", "timestamp", "signature"),
    [
        (None, _TIMESTAMP, _SIGNATURE),
        ("ambiguous.id", _TIMESTAMP, _SIGNATURE),
        (_ID, None, _SIGNATURE),
        (_ID, "1800000000.0", _SIGNATURE),
        (_ID, "9" * 100, _SIGNATURE),
        (_ID, _TIMESTAMP, None),
        (_ID, _TIMESTAMP, _SIGNATURE.replace("v1,", "v2a,")),
        (_ID, _TIMESTAMP, "v1,é"),
    ],
)
def test_rejects_missing_or_malformed_signed_headers(
    message_id: str | None, timestamp: str | None, signature: str | None
) -> None:
    verifier = StandardWebhookVerifier(_KEY, clock=lambda: 1800000000)

    assert not verifier.verify(
        _BODY, message_id=message_id, timestamp=timestamp, signature=signature
    )


def test_invalid_setup_rejects_secrets_without_echoing_them() -> None:
    with pytest.raises(ValueError, match="signing token") as caught:
        StandardWebhookVerifier("whsec_invalid-secret!")

    assert caught.value.__context__ is None
    assert "invalid-secret" not in str(caught.value)

    with pytest.raises(ValueError, match="byte webhook key"):
        StandardWebhookVerifier(b"too short")

    with pytest.raises(ValueError, match="tolerance"):
        StandardWebhookVerifier(_KEY, tolerance=-1)
