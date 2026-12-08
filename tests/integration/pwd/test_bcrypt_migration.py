import pytest
from pwdlib.hashers.bcrypt import BcryptHasher

from papilio_security.pwd import Passwords, PasswordVerificationError


@pytest.mark.parametrize("use_native", [False, True])
def test_bcrypt_migration_requires_opt_in_and_upgrades_only_a_valid_login(
    use_native: bool,
) -> None:
    password = b"old customer password"
    legacy = BcryptHasher(rounds=4)
    stored = legacy.hash(password)

    with pytest.raises(PasswordVerificationError):
        Passwords().verify_and_update(password, stored)

    passwords = Passwords(legacy_hashers=(legacy,)) if use_native else Passwords(legacy_bcrypt=True)
    assert passwords.verify_and_update(b"wrong", stored) == (False, None)

    valid, replacement = passwords.verify_and_update(password, stored)
    assert valid
    assert replacement is not None
    assert replacement.startswith("$argon2id$")
    assert passwords.verify(password, replacement)
