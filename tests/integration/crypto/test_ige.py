import pytest

from papilio_security.crypto.ige import decrypt_blocks, encrypt_blocks

_KEY = bytes(range(32))
_IV = bytes(range(32, 64))
_BLOCKS = b"0123456789ABCDEFfedcba9876543210"
# Generated with OpenSSL's AES_ige_encrypt and a 256-bit key schedule.
_CIPHERTEXT = bytes.fromhex("dec2ee7feb85f7bd7fa4712df3319c1f11ae4ca56ab7b5a5a50f1497b6ebafd3")


def test_encrypts_and_decrypts_the_openssl_vector_without_padding() -> None:
    assert encrypt_blocks(_BLOCKS, key=_KEY, iv=_IV) == _CIPHERTEXT
    assert decrypt_blocks(_CIPHERTEXT, key=_KEY, iv=_IV) == _BLOCKS


def test_empty_input_is_not_padded() -> None:
    assert encrypt_blocks(b"", key=_KEY, iv=_IV) == b""
    assert decrypt_blocks(b"", key=_KEY, iv=_IV) == b""


@pytest.mark.parametrize("decrypt", [False, True])
@pytest.mark.parametrize(
    ("data", "key", "iv", "error"),
    [
        (_BLOCKS, _KEY[:-1], _IV, "key must be 32 bytes"),
        (_BLOCKS, _KEY, _IV[:-1], "IV must be 32 bytes"),
        (_BLOCKS[:-1], _KEY, _IV, "multiple of 16 bytes"),
    ],
)
def test_rejects_malformed_inputs(
    data: bytes, key: bytes, iv: bytes, error: str, *, decrypt: bool
) -> None:
    operation = decrypt_blocks if decrypt else encrypt_blocks
    with pytest.raises(ValueError, match=error):
        operation(data, key=key, iv=iv)
