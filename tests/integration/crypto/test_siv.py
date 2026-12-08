import pytest

from papilio_security.crypto.siv import AesSivBox, InvalidTag


def test_rfc_5297_deterministic_ciphertext() -> None:
    key = bytes.fromhex("fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    value = bytes.fromhex("112233445566778899aabbccddee")
    context = bytes.fromhex("101112131415161718191a1b1c1d1e1f2021222324252627")
    expected = bytes.fromhex("85632d07c6e8f37f950acd320a2ecc9340c02b9690c4dc04daef7f6afe5c")
    box = AesSivBox(key)

    assert box.encrypt(value, aad=[context]) == expected
    assert box.decrypt(expected, aad=[context]) == value


def test_rfc_5297_nonce_and_context_order() -> None:
    key = bytes.fromhex("7f7e7d7c7b7a79787776757473727170404142434445464748494a4b4c4d4e4f")
    value = b"this is some plaintext to encrypt using SIV-AES"
    first = bytes.fromhex(
        "00112233445566778899aabbccddeeffdeaddadadeaddadaffeeddccbbaa99887766554433221100"
    )
    second = bytes.fromhex("102030405060708090a0")
    nonce = bytes.fromhex("09f911029d74e35bd84156c5635688c0")
    expected = bytes.fromhex(
        "7bdb6e3b432667eb06f4d14bff2fbd0fcb900f2fddbe404326601965c889bf17"
        "dba77ceb094fa663b7a3f748ba8af829ea64ad544a272e9c485b62a3fd5c0d"
    )
    box = AesSivBox(key)
    context = [first, second, nonce]
    reordered = [second, first, nonce]
    modified = expected[:-1] + bytes([expected[-1] ^ 1])

    assert box.encrypt(value, aad=context) == expected
    assert box.decrypt(expected, aad=context) == value
    with pytest.raises(InvalidTag):
        box.decrypt(expected, aad=reordered)
    with pytest.raises(InvalidTag):
        box.decrypt(modified, aad=context)
