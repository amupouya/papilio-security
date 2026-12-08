from dataclasses import replace
from itertools import count
from typing import Literal

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, AESGCMSIV, ChaCha20Poly1305

from papilio_security.crypto.aead import AesGcmBox, AesGcmSivBox, ChaChaBox, InvalidTag, Sealed

_VALUE = b"example\x00\xff"
_AAD = b"account-42"


@pytest.mark.parametrize(
    ("box_type", "native_type", "bits"),
    [(AesGcmBox, AESGCM, 128), (AesGcmSivBox, AESGCMSIV, 192)],
)
def test_aes_uses_random_nonces_and_matches_native_wire_fields(
    box_type: type[AesGcmBox] | type[AesGcmSivBox],
    native_type: type[AESGCM] | type[AESGCMSIV],
    bits: Literal[128, 192],
) -> None:
    key = box_type.generate_key(bits)
    box = box_type(key)
    native = native_type(key)

    first = box.encrypt(_VALUE, aad=_AAD)
    second = box.encrypt(_VALUE, aad=_AAD)
    assert len(first.nonce) == len(second.nonce) == 12
    assert first.nonce != second.nonce
    assert native.decrypt(first.nonce, first.ciphertext, _AAD) == _VALUE

    # A locally generated key avoids reusing this test nonce with the first box.
    other_key = native_type.generate_key(bits)
    other_native = native_type(other_key)
    nonce = bytes(12)
    native_ciphertext = other_native.encrypt(nonce, _VALUE, _AAD)
    sealed = Sealed(nonce=nonce, ciphertext=native_ciphertext)
    reader = box_type(other_key)
    assert reader.decrypt(sealed, aad=_AAD) == _VALUE


@pytest.mark.parametrize(
    ("key_length", "result"),
    [
        (16, "296c7889fd99f41917f4462008299c5102745aaa3a0c469fad9e075a"),
        (32, "163d6f9cc1b346cd453a2e4cc1a4a19ae800941ccdc57cc8413c277f"),
    ],
)
def test_aes_gcm_siv_matches_rfc_8452_with_context(key_length: int, result: str) -> None:
    # Appendix C.1 and C.2, 12-byte plaintext and one byte of AAD.
    key = b"\x01" + bytes(key_length - 1)
    nonce = b"\x03" + bytes(11)
    value = b"\x02" + bytes(11)
    ciphertext = bytes.fromhex(result)
    expected = Sealed(nonce=nonce, ciphertext=ciphertext)
    box = AesGcmSivBox(key, nonce_source=lambda: nonce)

    assert box.encrypt(value, aad=b"\x01") == expected
    assert box.decrypt(expected, aad=b"\x01") == value


def test_chacha_uses_caller_nonces_and_matches_native_wire_fields() -> None:
    key = ChaChaBox.generate_key()
    sequence = count(1)

    def next_nonce() -> bytes:
        return next(sequence).to_bytes(12, "big")

    box = ChaChaBox(key, nonce_source=next_nonce)
    native = ChaCha20Poly1305(key)
    first = box.encrypt(_VALUE, aad=_AAD)
    second = box.encrypt(_VALUE, aad=_AAD)
    assert first.nonce == (1).to_bytes(12, "big")
    assert second.nonce == (2).to_bytes(12, "big")
    assert native.decrypt(first.nonce, first.ciphertext, _AAD) == _VALUE

    nonce = (3).to_bytes(12, "big")
    native_ciphertext = native.encrypt(nonce, _VALUE, _AAD)
    sealed = Sealed(nonce=nonce, ciphertext=native_ciphertext)
    assert box.decrypt(sealed, aad=_AAD) == _VALUE
    assert next(sequence) == 3


@pytest.mark.parametrize("kind", ["aes", "aes-siv", "chacha"])
def test_authentication_rejects_modified_metadata_ciphertext_and_keys(kind: str) -> None:
    if kind == "aes":
        box = AesGcmBox(AesGcmBox.generate_key())
        wrong_key = AesGcmBox(AesGcmBox.generate_key())
    elif kind == "aes-siv":
        key = AesGcmSivBox.generate_key()
        other_key = AesGcmSivBox.generate_key()
        box = AesGcmSivBox(key)
        wrong_key = AesGcmSivBox(other_key)
    else:
        # Each box has a different test key, and the original box encrypts once.
        box = ChaChaBox(ChaChaBox.generate_key(), nonce_source=lambda: bytes(12))
        wrong_key = ChaChaBox(ChaChaBox.generate_key(), nonce_source=lambda: bytes(12))

    sealed = box.encrypt(_VALUE, aad=_AAD)

    with pytest.raises(InvalidTag):
        box.decrypt(sealed, aad=b"account-99")
    with pytest.raises(InvalidTag):
        wrong_key.decrypt(sealed, aad=_AAD)

    wrong_nonce = bytes([sealed.nonce[0] ^ 1]) + sealed.nonce[1:]
    modified = sealed.ciphertext[:-1] + bytes([sealed.ciphertext[-1] ^ 1])
    for changed in (
        replace(sealed, nonce=wrong_nonce),
        replace(sealed, nonce=b"short"),
        replace(sealed, ciphertext=modified),
        replace(sealed, ciphertext=sealed.ciphertext[:-1]),
    ):
        with pytest.raises(InvalidTag):
            box.decrypt(changed, aad=_AAD)


def test_wrong_sized_nonce_source_is_rejected() -> None:
    box = AesGcmBox(AesGcmBox.generate_key(), nonce_source=lambda: bytes(8))

    with pytest.raises(ValueError, match="12 bytes"):
        box.encrypt(_VALUE)
