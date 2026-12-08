import pytest
from joserfc.jwe import JWERegistry, decrypt_compact, encrypt_compact
from joserfc.jwk import OctKey

from papilio_security.crypto.jwe import InvalidJwe, JweBox

_KEY = bytes(range(32))
_VALUE = b"invoice\x00\xff"


def test_compact_jwe_matches_native_format_and_reads_independent_fixture() -> None:
    # Produced independently with jwcrypto 1.6.3 using the same fixed test key.
    fixture = (
        "eyJhbGciOiJBMjU2S1ciLCJlbmMiOiJBMjU2R0NNIn0."
        "UFyNB0iLearn8W6IYHAME5Op15wJgUIU9hh3b3shf9vSAYTPXos2vQ."
        "IPfZ09xCrXjFifnz.crlPL7EHNmXi.oSAIPTKACdnvk2ENIqHKBg"
    )
    box = JweBox(_KEY)
    assert box.decrypt(fixture) == _VALUE

    first = box.encrypt(_VALUE)
    second = box.encrypt(_VALUE)
    assert first.split(".")[1] != second.split(".")[1]
    key = OctKey.import_key(_KEY)
    native = decrypt_compact(first, key, algorithms=("A256KW", "A256GCM"))
    assert native.plaintext == _VALUE


def test_rejects_wrong_keys_and_invalid_messages() -> None:
    box = JweBox(_KEY)
    wrong_key = JweBox(bytes(reversed(_KEY)))
    token = box.encrypt(_VALUE)
    header, wrapped, iv, ciphertext, tag = token.split(".")
    replacement = "B" if tag[0] == "A" else "A"
    modified = ".".join((header, wrapped, iv, ciphertext, replacement + tag[1:]))

    with pytest.raises(InvalidJwe):
        wrong_key.decrypt(token)
    with pytest.raises(InvalidJwe):
        box.decrypt(modified)
    with pytest.raises(InvalidJwe):
        box.decrypt("not compact JWE")


def test_profile_is_bound_to_options_and_disallows_compression() -> None:
    box = JweBox(_KEY)
    alternate = JweBox(_KEY, enc="A128GCM")
    token = alternate.encrypt(_VALUE)

    assert alternate.decrypt(token) == _VALUE
    with pytest.raises(InvalidJwe):
        box.decrypt(token)

    header = {"alg": "A256KW", "enc": "A256GCM", "zip": "DEF"}
    registry = JWERegistry(algorithms=("A256KW", "A256GCM", "DEF"))
    key = OctKey.import_key(_KEY)
    compressed = encrypt_compact(header, _VALUE, key, registry=registry)
    with pytest.raises(InvalidJwe):
        box.decrypt(compressed)


def test_supports_empty_bytes_and_symmetric_size_limit() -> None:
    key = JweBox.generate_key("A128KW")
    box = JweBox(key, alg="A128KW", max_size=4)
    unrestricted = JweBox(key, alg="A128KW")
    empty = box.encrypt(b"")
    bounded = box.encrypt(b"1234")
    oversized = unrestricted.encrypt(b"12345")

    assert box.decrypt(empty) == b""
    assert box.decrypt(bounded) == b"1234"
    with pytest.raises(ValueError, match="exceeds"):
        box.encrypt(b"12345")
    with pytest.raises(InvalidJwe):
        box.decrypt(oversized)
    with pytest.raises(ValueError, match="32-byte wrapping key"):
        JweBox(key)
