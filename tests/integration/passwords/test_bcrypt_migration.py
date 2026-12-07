import pytest
from pwdlib.hashers.bcrypt import BcryptHasher

from papilio_security.passwords import Passwords, PasswordVerificationError


def test_bcrypt_migration_requires_opt_in_and_upgrades_only_a_valid_login() -> None:
    password = b"old customer password"
    stored = BcryptHasher(rounds=4).hash(password)

    with pytest.raises(PasswordVerificationError):
        Passwords().verify_and_update(password, stored)

    passwords = Passwords(legacy_bcrypt=True)
    assert passwords.verify_and_update(b"wrong", stored) == (False, None)

    valid, replacement = passwords.verify_and_update(password, stored)
    assert valid
    assert replacement is not None
    assert replacement.startswith("$argon2id$")
    assert passwords.verify(password, replacement)
