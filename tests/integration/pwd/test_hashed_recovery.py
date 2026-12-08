import pytest

from papilio_security.pwd import Passwords
from papilio_security.tokens import HashedRecoveryCodes


def test_short_recovery_codes_use_the_salted_password_profile() -> None:
    passwords = Passwords()
    codes = HashedRecoveryCodes(passwords)
    issued = codes.issue()
    canonical = issued.code.replace("-", "")
    another_hash = passwords.hash(canonical)

    assert len(canonical) == 16
    assert issued.verifier.startswith("$argon2id$")
    assert another_hash != issued.verifier
    assert codes.matches(canonical.lower(), issued.verifier)
    assert codes.matches(issued.code, another_hash)
    assert not codes.matches("invalid", issued.verifier)
    with pytest.raises(ValueError, match="64 bits"):
        HashedRecoveryCodes(passwords, entropy_bytes=7)
