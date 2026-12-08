import pytest
from nacl.bindings import (
    crypto_secretstream_xchacha20poly1305_init_pull,
    crypto_secretstream_xchacha20poly1305_init_push,
    crypto_secretstream_xchacha20poly1305_pull,
    crypto_secretstream_xchacha20poly1305_push,
    crypto_secretstream_xchacha20poly1305_state,
    crypto_secretstream_xchacha20poly1305_TAG_FINAL,
    crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
    crypto_secretstream_xchacha20poly1305_TAG_REKEY,
)

from papilio_security.crypto.stream import CryptoError, StreamReader, StreamWriter, generate_key

_AAD = b"archive-42"


def test_native_reader_accepts_writer_frames_and_final_data() -> None:
    key = generate_key()
    writer = StreamWriter(key, aad=_AAD)
    first = writer.push(b"first")
    last = writer.finish(b"last")

    state = crypto_secretstream_xchacha20poly1305_state()
    crypto_secretstream_xchacha20poly1305_init_pull(state, writer.header, key)
    assert crypto_secretstream_xchacha20poly1305_pull(state, first, _AAD) == (
        b"first",
        crypto_secretstream_xchacha20poly1305_TAG_MESSAGE,
    )
    assert crypto_secretstream_xchacha20poly1305_pull(state, last, _AAD) == (
        b"last",
        crypto_secretstream_xchacha20poly1305_TAG_FINAL,
    )
    with pytest.raises(ValueError, match="finished"):
        writer.push(b"unexpected")
    with pytest.raises(ValueError, match="finished"):
        writer.finish()


def test_reader_accepts_native_rekey_and_final_frames() -> None:
    key = generate_key()
    state = crypto_secretstream_xchacha20poly1305_state()
    header = crypto_secretstream_xchacha20poly1305_init_push(state, key)
    first = crypto_secretstream_xchacha20poly1305_push(
        state, b"first", _AAD, crypto_secretstream_xchacha20poly1305_TAG_REKEY
    )
    last = crypto_secretstream_xchacha20poly1305_push(
        state, b"last", _AAD, crypto_secretstream_xchacha20poly1305_TAG_FINAL
    )

    reader = StreamReader(key, header, aad=_AAD)
    assert reader.pull(first) == b"first"
    assert reader.pull(last) == b"last"
    assert reader.finish() is None
    with pytest.raises(CryptoError, match="after the end"):
        reader.pull(last)


def test_eof_requires_final_frame_even_if_received_frames_are_authentic() -> None:
    key = generate_key()
    writer = StreamWriter(key)
    first = writer.push(b"first")
    reader = StreamReader(key, writer.header)

    assert reader.pull(first) == b"first"
    with pytest.raises(CryptoError, match="missing its final frame"):
        reader.finish()


def test_empty_stream_still_has_an_authenticated_final_frame() -> None:
    key = generate_key()
    writer = StreamWriter(key)
    empty = writer.finish()

    reader = StreamReader(key, writer.header)
    assert reader.pull(empty) == b""
    reader.finish()


def test_rejects_reordered_or_modified_frames_wrong_key_and_wrong_aad() -> None:
    key = generate_key()
    writer = StreamWriter(key, aad=_AAD)
    first = writer.push(b"first")
    last = writer.finish()
    wrong_key = generate_key()

    for frame, context, candidate in (
        (last, _AAD, key),
        (first[:-1], _AAD, key),
        (b"", _AAD, key),
        (first, b"other-context", key),
        (first, _AAD, wrong_key),
    ):
        reader = StreamReader(candidate, writer.header, aad=context)
        with pytest.raises(CryptoError):
            reader.pull(frame)
