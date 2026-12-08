from hmac import digest

import pytest

from papilio_security.tokens import RecoveryCodes


def test_recovery_code_can_be_read_without_exposing_code_in_repr() -> None:
    key = RecoveryCodes.generate_key()
    codes = RecoveryCodes(key)
    issued = codes.issue()
    normalized = issued.code.lower().replace("-", "")
    restarted = RecoveryCodes(key)

    assert len(normalized) == 24
    assert issued.code not in repr(issued)
    assert repr(issued.verifier) not in repr(issued)
    assert codes.matches(normalized, issued.verifier)
    assert restarted.verifier_for(issued.code) == issued.verifier


def test_recovery_rejects_wrong_keys_and_malformed_input() -> None:
    codes = RecoveryCodes(bytes(32))
    other = RecoveryCodes(bytes(range(32)))
    issued = codes.issue()
    assert not other.matches(issued.code, issued.verifier)
    assert codes.verifier_for("0" * 16) is None
    assert not codes.matches("A" * 8192, issued.verifier)


def test_hmac_recovery_entropy_is_configurable_and_legacy_is_opt_in() -> None:
    key = bytes(32)
    minimum = RecoveryCodes(key, entropy_bytes=14)
    assert len(minimum.issue().code.replace("-", "")) == 23

    original = "ABCD-EFGH-IJKL-MNOP"
    verifier = digest(key, b"papilio-security:recovery-code\0ABCDEFGHIJKLMNOP", "sha256")
    migration = RecoveryCodes(key, previous_entropy_bytes=(10,))

    assert minimum.verifier_for(original) is None
    assert migration.matches(original, verifier)
    with pytest.raises(ValueError, match="112 bits"):
        RecoveryCodes(key, entropy_bytes=10)
