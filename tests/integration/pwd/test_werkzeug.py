import pytest
from werkzeug.security import generate_password_hash

from papilio_security.pwd import Passwords, PasswordVerificationError
from papilio_security.pwd.werkzeug import WerkzeugLegacy


@pytest.mark.parametrize("method", ["scrypt", "pbkdf2:sha256:1000"])
def test_werkzeug_hashes_migrate_only_after_verification(method: str) -> None:
    password = "legacy password é"
    stored = generate_password_hash(password, method=method)
    passwords = Passwords(legacy_hashers=(WerkzeugLegacy(),))

    assert passwords.verify_and_update("wrong", stored) == (False, None)
    valid, replacement = passwords.verify_and_update(password.encode(), stored.encode())

    assert valid
    assert replacement is not None and replacement.startswith("$argon2id$")
    assert passwords.verify(password, replacement)


def test_malformed_werkzeug_cost_is_reported_without_the_record() -> None:
    passwords = Passwords(legacy_hashers=(WerkzeugLegacy(),))

    with pytest.raises(PasswordVerificationError) as error:
        passwords.verify("password", "scrypt:invalid:8:1$salt$stored")

    assert error.value.__context__ is None
