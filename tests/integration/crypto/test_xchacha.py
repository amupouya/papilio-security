from dataclasses import replace
from secrets import token_bytes

import pytest
from nacl.bindings import (
    crypto_aead_xchacha20poly1305_ietf_decrypt,
    crypto_aead_xchacha20poly1305_ietf_encrypt,
)

from papilio_security.crypto.xchacha import CryptoError, Sealed, XChaChaBox

_VALUE = b"example\x00\xff"
_AAD = b"account-42"


def test_random_nonces_and_native_interoperability() -> None:
    key = XChaChaBox.generate_key()
    box = XChaChaBox(key)

    first = box.encrypt(_VALUE, aad=_AAD)
    second = box.encrypt(_VALUE, aad=_AAD)
    assert len(first.nonce) == len(second.nonce) == 24
    assert first.nonce != second.nonce
    native_value = crypto_aead_xchacha20poly1305_ietf_decrypt(
        first.ciphertext, _AAD, first.nonce, key
    )
    assert native_value == _VALUE

    native_key = XChaChaBox.generate_key()
    nonce = token_bytes(24)
    native_ciphertext = crypto_aead_xchacha20poly1305_ietf_encrypt(_VALUE, _AAD, nonce, native_key)
    assert XChaChaBox(native_key).decrypt(Sealed(nonce, native_ciphertext), aad=_AAD) == _VALUE


def test_custom_nonce_and_empty_payload_without_context() -> None:
    nonces = iter((bytes(24), (1).to_bytes(24, "big")))
    box = XChaChaBox(XChaChaBox.generate_key(), nonce_source=nonces.__next__)

    first = box.encrypt(b"")
    assert box.decrypt(first) == b""
    second = box.encrypt(_VALUE)
    assert first.nonce == bytes(24)
    assert second.nonce == (1).to_bytes(24, "big")


def test_wrong_key_context_or_modified_ciphertext_cannot_decrypt() -> None:
    box = XChaChaBox(XChaChaBox.generate_key())
    sealed = box.encrypt(_VALUE, aad=_AAD)

    with pytest.raises(CryptoError):
        box.decrypt(sealed, aad=b"account-99")
    with pytest.raises(CryptoError):
        XChaChaBox(XChaChaBox.generate_key()).decrypt(sealed, aad=_AAD)

    modified_nonce = bytes([sealed.nonce[0] ^ 1]) + sealed.nonce[1:]
    modified_tag = sealed.ciphertext[:-1] + bytes([sealed.ciphertext[-1] ^ 1])
    for changed in (
        replace(sealed, nonce=modified_nonce),
        replace(sealed, nonce=sealed.nonce[:-1]),
        replace(sealed, ciphertext=modified_tag),
        replace(sealed, ciphertext=b""),
    ):
        with pytest.raises(CryptoError):
            box.decrypt(changed, aad=_AAD)


def test_invalid_key_or_nonce_source_is_rejected() -> None:
    with pytest.raises(ValueError, match="32 bytes"):
        XChaChaBox(bytes(16))

    box = XChaChaBox(XChaChaBox.generate_key(), nonce_source=lambda: bytes(12))
    with pytest.raises(ValueError, match="24 bytes"):
        box.encrypt(_VALUE)
