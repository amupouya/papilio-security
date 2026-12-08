from time import time

import pytest
from stripe import WebhookSignature

from papilio_security.signing.stripe import StripeVerifier

_SECRET = "whsec_example_current"
_PREVIOUS = "whsec_example_previous"
_BODY = '{"id":"evt_demo","description":"پرداخت"}'


def _header(secret: str, timestamp: int | None = None) -> str:
    return WebhookSignature.generate_signature_header(  # pyright: ignore[reportUnknownMemberType]
        _BODY, secret, timestamp
    )


def test_official_sdk_signature_matches_only_the_original_body_and_secret() -> None:
    raw = _BODY.encode("utf-8")
    signature = _header(_SECRET)
    verifier = StripeVerifier(_SECRET)

    assert verifier.verify(raw, signature)
    assert not verifier.verify(raw + b"\n", signature)
    assert not verifier.verify(b"\xff", signature)
    assert not StripeVerifier(_PREVIOUS).verify(raw, signature)


@pytest.mark.parametrize("signature", [None, "", "t=not-a-number,v1=invalid", "v1=invalid"])
def test_missing_or_malformed_signatures_return_false(signature: str | None) -> None:
    verifier = StripeVerifier(_SECRET)

    assert not verifier.verify(_BODY.encode("utf-8"), signature)


def test_native_tolerance_controls_how_old_a_delivery_may_be() -> None:
    raw = _BODY.encode("utf-8")
    timestamp = int(time()) - 90
    signature = _header(_SECRET, timestamp)

    assert not StripeVerifier(_SECRET, tolerance=30).verify(raw, signature)
    assert StripeVerifier(_SECRET, tolerance=180).verify(raw, signature)


def test_rotation_only_accepts_configured_secrets() -> None:
    raw = _BODY.encode("utf-8")
    timestamp = int(time())
    previous = _header(_PREVIOUS, timestamp)
    current = _header(_SECRET, timestamp)
    both = previous + "," + current.partition(",")[2]
    rotating = StripeVerifier(_SECRET, previous_secrets=(_PREVIOUS,))
    current_only = StripeVerifier(_SECRET)

    assert rotating.verify(raw, previous)
    assert current_only.verify(raw, both)
    assert not current_only.verify(raw, previous)


def test_invalid_configuration_is_rejected_without_exposing_secrets() -> None:
    with pytest.raises(ValueError, match="secrets must not be empty") as invalid:
        StripeVerifier(_SECRET, previous_secrets=(" ",))
    assert _SECRET not in str(invalid.value)

    with pytest.raises(ValueError, match="tolerance must be positive"):
        StripeVerifier(_SECRET, tolerance=0)
