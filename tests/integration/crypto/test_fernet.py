from base64 import urlsafe_b64decode, urlsafe_b64encode
from time import time

import pytest
from cryptography.fernet import Fernet

from papilio_security.crypto.fernet import FernetBox, InvalidToken


def test_native_fernet_tokens_round_trip_in_both_directions() -> None:
    key = FernetBox.generate_key()
    native = Fernet(key)
    box = FernetBox(key.decode("ascii"))
    payload = b"secret\x00\xff"

    assert native.decrypt(box.encrypt(payload)) == payload
    assert box.decrypt(native.encrypt(payload).decode("ascii")) == payload


def test_rotation_preserves_timestamp_and_uses_the_active_key() -> None:
    current_key = FernetBox.generate_key()
    previous_key = FernetBox.generate_key()
    current, previous = Fernet(current_key), Fernet(previous_key)
    box = FernetBox(current_key, previous_keys=(previous_key.decode("ascii"),))
    issued_at = int(time()) - 900
    older = previous.encrypt_at_time(b"older data", issued_at)

    assert box.decrypt(older) == b"older data"
    assert current.decrypt(box.encrypt(b"new data")) == b"new data"
    rotated = box.rotate(older.decode("ascii"))
    assert current.decrypt(rotated) == b"older data"
    assert current.extract_timestamp(rotated) == issued_at

    with pytest.raises(InvalidToken):
        current.decrypt(older)
    with pytest.raises(InvalidToken):
        previous.decrypt(rotated)
    with pytest.raises(InvalidToken):
        box.decrypt(rotated, ttl=300)


def test_refuses_modified_tokens_and_wrong_keys() -> None:
    box = FernetBox(FernetBox.generate_key())
    token = box.encrypt(b"example secret")
    body = bytearray(urlsafe_b64decode(token))
    body[-1] ^= 1
    modified = urlsafe_b64encode(body)

    with pytest.raises(InvalidToken):
        box.decrypt(modified)
    with pytest.raises(InvalidToken):
        box.rotate(modified)

    wrong = FernetBox(FernetBox.generate_key())
    with pytest.raises(InvalidToken):
        wrong.decrypt(token)
