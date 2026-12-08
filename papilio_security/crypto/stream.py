"""Authenticated streams of independently framed chunks."""

try:
    from nacl.bindings import crypto_secretstream_xchacha20poly1305_init_pull as _init_pull
    from nacl.bindings import crypto_secretstream_xchacha20poly1305_init_push as _init_push
    from nacl.bindings import crypto_secretstream_xchacha20poly1305_keygen as _keygen
    from nacl.bindings import crypto_secretstream_xchacha20poly1305_pull as _pull
    from nacl.bindings import crypto_secretstream_xchacha20poly1305_push as _push
    from nacl.bindings import crypto_secretstream_xchacha20poly1305_state as _State
    from nacl.bindings import crypto_secretstream_xchacha20poly1305_TAG_FINAL as _FINAL
    from nacl.bindings import crypto_secretstream_xchacha20poly1305_TAG_MESSAGE as _MESSAGE
    from nacl.exceptions import CryptoError
except ModuleNotFoundError as error:
    if error.name != "nacl":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[secretstream]' to use Secretstream.",
        name=error.name,
    ) from error

__all__ = ["CryptoError", "StreamReader", "StreamWriter", "generate_key"]


def generate_key() -> bytes:
    """Generate a 256-bit Secretstream key."""
    return _keygen()


class StreamWriter:
    """Encrypt ordered chunks into native libsodium Secretstream frames."""

    def __init__(self, key: bytes, *, aad: bytes | None = None) -> None:
        state = _State()
        self._header = _init_push(state, key)
        self._state: _State | None = state
        self._aad = aad

    @property
    def header(self) -> bytes:
        """Store or send this native header before the frames."""
        return self._header

    def push(self, chunk: bytes) -> bytes:
        """Encrypt one non-final chunk."""
        return self._encode(chunk, _MESSAGE)

    def finish(self, chunk: bytes = b"") -> bytes:
        """Encrypt the final chunk and release the stream state."""
        frame = self._encode(chunk, _FINAL)
        self._state = None
        return frame

    def _encode(self, chunk: bytes, tag: int) -> bytes:
        state = self._state
        if state is None:
            raise ValueError("The stream writer has already finished.")
        return _push(state, chunk, self._aad, tag)


class StreamReader:
    """Authenticate and decrypt native Secretstream frames in order."""

    def __init__(self, key: bytes, header: bytes, *, aad: bytes | None = None) -> None:
        state = _State()
        _init_pull(state, header, key)
        self._state: _State | None = state
        self._aad = aad

    def pull(self, frame: bytes) -> bytes:
        """Read one complete ciphertext frame, including a possible final frame."""
        state = self._state
        if state is None:
            raise CryptoError("Unexpected frame after the end of the stream.")
        chunk, tag = _pull(state, frame, self._aad)
        if tag == _FINAL:
            self._state = None
        return chunk

    def finish(self) -> None:
        """Check at EOF that the stream ended with an authenticated final frame."""
        if self._state is not None:
            raise CryptoError("The stream is missing its final frame.")
