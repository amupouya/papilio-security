from slack_sdk.signature import SignatureVerifier

from papilio_security.signing.slack import SlackVerifier

_SECRET = "local-test-slack-secret"
_TS = "1800000000"
_BODY = "text=سلام".encode()


def _signature() -> str:
    native = SignatureVerifier(signing_secret=_SECRET)
    signature = native.generate_signature(timestamp=_TS, body=_BODY)
    assert signature is not None
    return signature


def test_native_slack_signature_covers_body_and_timestamp() -> None:
    signature = _signature()
    verifier = SlackVerifier(_SECRET, clock=lambda: 1800000000)

    assert verifier.verify(_BODY, timestamp=_TS, signature=signature)
    assert not verifier.verify(_BODY + b"!", timestamp=_TS, signature=signature)
    assert not verifier.verify(_BODY, timestamp="1800000001", signature=signature)
    assert not verifier.verify(_BODY, timestamp=_TS, signature="v0=é")
    assert not verifier.verify(b"\xff", timestamp=_TS, signature=signature)


def test_checks_configured_age_in_both_directions() -> None:
    signature = _signature()
    old = SlackVerifier(_SECRET, tolerance=5, clock=lambda: 1800000006)
    early = SlackVerifier(_SECRET, tolerance=5, clock=lambda: 1799999994)
    boundary = SlackVerifier(_SECRET, tolerance=5, clock=lambda: 1800000005)

    assert boundary.verify(_BODY, timestamp=_TS, signature=signature)
    assert not old.verify(_BODY, timestamp=_TS, signature=signature)
    assert not early.verify(_BODY, timestamp=_TS, signature=signature)
    assert not boundary.verify(_BODY, timestamp=None, signature=signature)
    assert not boundary.verify(_BODY, timestamp="not-a-time", signature=signature)
