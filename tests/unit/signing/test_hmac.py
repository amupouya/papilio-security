from papilio_security.signing.hmac import HMACVerifier

_KEY = b"\x0b" * 20
_BODY = b"Hi There"


def test_verifies_rfc_4231_sha256_vector() -> None:
    signature = bytes.fromhex("b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7")
    verifier = HMACVerifier(_KEY)

    assert verifier.verify(_BODY, signature)
    assert not verifier.verify(_BODY + b"\n", signature)
    assert not verifier.verify(_BODY, signature[:-1])


def test_supports_configured_sha512() -> None:
    signature = bytes.fromhex(
        "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cde"
        "daa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
    )
    assert HMACVerifier(_KEY, algorithm="sha512").verify(_BODY, signature)
    assert not HMACVerifier(_KEY).verify(_BODY, signature)
