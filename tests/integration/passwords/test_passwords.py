import pytest
from argon2 import PasswordHasher
from pwdlib.hashers.argon2 import Argon2Hasher

from papilio_security.passwords import Passwords, PasswordVerificationError


def test_new_hashes_are_salted_and_interoperate_with_argon2() -> None:
    passwords = Passwords()
    password = "test password with a Unicode character é"
    stored = passwords.hash(password)

    assert stored.startswith("$argon2id$")
    assert stored != passwords.hash(password)
    assert PasswordHasher().verify(stored, password)
    assert passwords.verify_and_update(password, stored) == (True, None)
    assert passwords.verify_and_update("wrong", stored) == (False, None)


def test_an_old_argon2_profile_is_upgraded_after_success() -> None:
    password = "test password"
    old = Argon2Hasher(memory_cost=19456, time_cost=2, parallelism=1)
    stored = old.hash(password)
    passwords = Passwords(argon2=Argon2Hasher(memory_cost=19456, time_cost=3, parallelism=1))

    valid, replacement = passwords.verify_and_update(password, stored)

    assert valid
    assert replacement is not None
    assert passwords.verify_and_update(password, replacement) == (True, None)


@pytest.mark.parametrize(
    "stored_hash",
    ["unrecognized-test-credential", "$argon2id$v=19$m=19456,t=2,p=1", b"\xff"],
)
def test_unreadable_hashes_raise_a_sanitized_error(stored_hash: str | bytes) -> None:
    passwords = Passwords()

    with pytest.raises(PasswordVerificationError) as err:
        passwords.verify_and_update("test password", stored_hash)

    assert str(err.value) == "Could not verify the stored password hash."
    assert err.value.__context__ is None

    with pytest.raises(PasswordVerificationError):
        passwords.verify("test password", stored_hash)
