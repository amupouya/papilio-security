import pytest
from django.contrib.auth.hashers import (
    BasePasswordHasher,
    PBKDF2PasswordHasher,
    PBKDF2SHA1PasswordHasher,
    ScryptPasswordHasher,
)

from papilio_security.pwd import Passwords, PasswordVerificationError
from papilio_security.pwd.django import DjangoLegacy


@pytest.mark.parametrize(
    "hasher",
    [PBKDF2PasswordHasher(), PBKDF2SHA1PasswordHasher(), ScryptPasswordHasher()],
)
def test_django_hashes_migrate_without_django_settings(hasher: BasePasswordHasher) -> None:
    password = "legacy password é"
    salt = hasher.salt()
    stored = hasher.encode(password, salt)
    passwords = Passwords(legacy_hashers=(DjangoLegacy(),))

    assert passwords.verify_and_update("wrong", stored) == (False, None)
    valid, replacement = passwords.verify_and_update(password, stored.encode())

    assert valid
    assert replacement is not None and replacement.startswith("$argon2id$")
    assert passwords.verify(password, replacement)


def test_malformed_django_cost_is_reported_without_the_record() -> None:
    passwords = Passwords(legacy_hashers=(DjangoLegacy(),))

    with pytest.raises(PasswordVerificationError) as error:
        passwords.verify("password", "pbkdf2_sha256$invalid$salt$stored")

    assert error.value.__context__ is None
