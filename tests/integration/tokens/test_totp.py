from base64 import b32encode
from typing import Literal

import pytest

from papilio_security.tokens.totp import Totp


@pytest.mark.parametrize(
    ("algorithm", "seed", "expected"),
    [
        ("sha1", b"12345678901234567890", "94287082"),
        ("sha256", b"12345678901234567890123456789012", "46119246"),
        (
            "sha512",
            b"1234567890123456789012345678901234567890123456789012345678901234",
            "90693936",
        ),
    ],
)
def test_rfc_6238_counter_and_algorithms(
    algorithm: Literal["sha1", "sha256", "sha512"],
    seed: bytes,
    expected: str,
) -> None:
    encoded = b32encode(seed)
    secret = encoded.decode("ascii")
    totp = Totp(secret, digits=8, algorithm=algorithm)

    assert totp.match(expected, at=59) == 1
    assert totp.match(expected, at=60) is None


def test_clock_skew_returns_original_counter_and_rejects_bad_codes() -> None:
    seed = b32encode(b"12345678901234567890")
    secret = seed.decode("ascii")
    totp = Totp(secret, digits=8, window=1)

    assert totp.match("94287082", at=60) == 1
    assert totp.match("94287082", at=90) is None
    assert totp.match("９４２８７０８２", at=59) is None
    assert totp.match("84755224", at=0) == 0


def test_enrollment_uri_preserves_authenticator_settings() -> None:
    secret = Totp.generate_secret()
    totp = Totp(secret, digits=8, period=45, algorithm="sha256")
    uri = totp.provisioning_uri("person@example.org", issuer="Papilio")

    assert uri.startswith("otpauth://totp/")
    assert "issuer=Papilio" in uri
    assert "algorithm=SHA256" in uri
    assert "digits=8" in uri and "period=45" in uri
