import pytest

from papilio_security.signing.gh import GitHubVerifier

# Published test values from GitHub's "Validating webhook deliveries" guide.
_SECRET = "It's a Secret to Everybody"
_BODY = b"Hello, World!"
_SIGNATURE = "sha256=757107ea0eb2509fc211221cce984b8a37570b6d7586c22c46f4379c8b043e17"


def test_verifies_the_published_github_signature() -> None:
    verifier = GitHubVerifier(_SECRET)

    assert verifier.verify(_BODY, _SIGNATURE)
    assert not verifier.verify(b"Hello, world!", _SIGNATURE)
    assert _SECRET not in repr(verifier)


def test_bytes_keys_work_and_wrong_keys_do_not() -> None:
    correct = GitHubVerifier(_SECRET.encode())
    wrong = GitHubVerifier(b"different test secret")

    assert correct.verify(_BODY, _SIGNATURE)
    assert not wrong.verify(_BODY, _SIGNATURE)


@pytest.mark.parametrize(
    "signature",
    [
        None,
        "",
        "sha1=" + "a" * 40,
        "sha256=" + "a" * 63,
        "sha256=" + "a" * 63 + "é",
        _SIGNATURE + "\n",
        _SIGNATURE + ", " + _SIGNATURE,
    ],
)
def test_rejects_malformed_or_ambiguous_headers(signature: str | None) -> None:
    verifier = GitHubVerifier(_SECRET)
    assert not verifier.verify(_BODY, signature)


@pytest.mark.parametrize("secret", ["", b"", "\ud800private"])
def test_invalid_secrets_fail_without_exposing_the_value(secret: str | bytes) -> None:
    with pytest.raises(ValueError, match="nonempty UTF-8") as caught:
        GitHubVerifier(secret)

    assert caught.value.__context__ is None
    assert "private" not in str(caught.value)
