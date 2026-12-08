import pytest

from papilio_security.tokens import Tokens


def test_issued_token_matches_without_revealing_secrets() -> None:
    tokens = Tokens(purpose="api-key")
    issued = tokens.issue()
    presented = tokens.parse(issued.token)

    assert presented is not None
    assert presented.id == issued.id
    assert len(issued.verifier) == 32
    assert tokens.matches(presented, issued.verifier)
    assert issued.token not in repr(issued)
    assert issued.token not in repr(presented)
    assert repr(issued.verifier) not in repr(issued)
    assert not tokens.matches(presented, b"")


@pytest.mark.parametrize(
    "invalid",
    [
        "",
        "pt2." + "a" * 22 + "." + "b" * 43,
        "pt1." + "a" * 21 + "." + "b" * 44,
        "pt1." + "a" * 22 + "." + "b" * 42 + "é",
        "pt1." + "a" * 22 + "." + "b" * 42 + "\n",
        "x" * 4096,
    ],
)
def test_parse_rejects_malformed_input(invalid: str) -> None:
    tokens = Tokens(purpose="password-reset")
    assert tokens.parse(invalid) is None


def test_verifier_wire_format_and_purpose_are_stable() -> None:
    resets = Tokens(purpose="password-reset")
    invites = Tokens(purpose="invite")
    raw = "pt1." + "A" * 22 + "." + "B" * 42 + "A"
    verifier = bytes.fromhex("45c80a7b40139762109b136581802cf3d511cd77416855632d70527042073d3a")

    presented = resets.parse(raw)
    assert presented is not None
    assert resets.matches(presented, verifier)
    assert not invites.matches(presented, verifier)

    for offset in (4, 27):
        altered = raw[:offset] + "C" + raw[offset + 1 :]
        tampered = resets.parse(altered)
        assert tampered is not None
        assert not resets.matches(tampered, verifier)


@pytest.mark.parametrize("purpose", ["", "password\0reset"])
def test_invalid_purpose_is_rejected_at_setup(purpose: str) -> None:
    with pytest.raises(ValueError, match="token purpose"):
        Tokens(purpose=purpose)
