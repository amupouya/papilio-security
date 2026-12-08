import pytest

from papilio_security.crypto.wrap import AesKeyWrap, InvalidUnwrap


@pytest.mark.parametrize(
    ("padded", "key", "material", "wrapped"),
    [
        (
            False,
            "000102030405060708090a0b0c0d0e0f",
            "00112233445566778899aabbccddeeff",
            "1fa68b0a8112b447aef34bd8fb5a7b829d3e862371d2cfe5",
        ),
        (
            True,
            "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8",
            "c37b7e6492584340bed12207808941155068f738",
            "138bdeaa9b8fa7fc61f97742e72248ee5ae6ae5360d1ae6a5f54f373fa543b6a",
        ),
        (
            True,
            "5840df6e29b02af1ab493b705bf16ea1ae8338f4dcc176a8",
            "466f7250617369",
            "afbeb0f07dfbf5419200f2ccb50bb24f",
        ),
    ],
)
def test_native_rfc_key_wrapping(padded: bool, key: str, material: str, wrapped: str) -> None:
    # RFC 3394 §4.1 and RFC 5649 §6.
    wrapping_key = bytes.fromhex(key)
    material_bytes = bytes.fromhex(material)
    wrapped_bytes = bytes.fromhex(wrapped)
    box = AesKeyWrap(wrapping_key, padded=padded)

    assert box.wrap(material_bytes) == wrapped_bytes
    assert box.unwrap(wrapped_bytes) == material_bytes


def test_key_wrap_rejects_bad_key_lengths_and_wrong_format() -> None:
    key = AesKeyWrap.generate_key()
    box = AesKeyWrap(key)
    padded = AesKeyWrap(key, padded=True)
    wrong_key = AesKeyWrap(AesKeyWrap.generate_key())
    material = bytes(range(16))
    wrapped = box.wrap(material)
    padded_wrapped = padded.wrap(material)
    modified = bytes([wrapped[0] ^ 1]) + wrapped[1:]

    with pytest.raises(ValueError):
        AesKeyWrap(b"short")
    with pytest.raises(ValueError):
        box.wrap(b"not aligned")
    with pytest.raises(InvalidUnwrap):
        box.unwrap(modified)
    with pytest.raises(InvalidUnwrap):
        box.unwrap(padded_wrapped)
    with pytest.raises(InvalidUnwrap):
        wrong_key.unwrap(wrapped)
