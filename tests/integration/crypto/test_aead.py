from dataclasses import replace
from itertools import count

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from papilio_security.crypto.aead import AesGcmBox, ChaChaBox, InvalidTag, Sealed

_VALUE = b"example\x00\xff"
_AAD = b"account-42"


def test_aes_gcm_uses_random_nonces_and_matches_native_wire_fields() -> None:
    key = AesGcmBox.generate_key(128)
    box = AesGcmBox(key)
    native = AESGCM(key)

    first = box.encrypt(_VALUE, aad=_AAD)
    second = box.encrypt(_VALUE, aad=_AAD)
    assert len(first.nonce) == len(second.nonce) == 12
    assert first.nonce != second.nonce
    assert native.decrypt(first.nonce, first.ciphertext, _AAD) == _VALUE

    # A locally generated key avoids reusing this test nonce with the first box.
    other_key = AESGCM.generate_key(128)
    other_native = AESGCM(other_key)
    nonce = bytes(12)
    native_ciphertext = other_native.encrypt(nonce, _VALUE, _AAD)
    sealed = Sealed(nonce=nonce, ciphertext=native_ciphertext)
    assert AesGcmBox(other_key).decrypt(sealed, aad=_AAD) == _VALUE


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


@pytest.mark.parametrize("kind", ["aes", "chacha"])
def test_authentication_rejects_modified_metadata_ciphertext_and_keys(kind: str) -> None:
    if kind == "aes":
        box = AesGcmBox(AesGcmBox.generate_key())
        wrong_key = AesGcmBox(AesGcmBox.generate_key())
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
