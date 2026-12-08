"""Raw AES-256-IGE blocks for compatibility with existing protocols."""

try:
    from cryptg import decrypt_ige as _decrypt
    from cryptg import encrypt_ige as _encrypt
except ModuleNotFoundError as error:
    if error.name != "cryptg":
        raise
    raise ModuleNotFoundError(
        "Install 'papilio-security[ige]' to use AES-256-IGE.",
        name=error.name,
    ) from error

__all__ = ["decrypt_blocks", "encrypt_blocks"]


def _validate(blocks: bytes, key: bytes, iv: bytes) -> None:
    if len(key) != 32:
        raise ValueError("The AES-256-IGE key must be 32 bytes.")
    if len(iv) != 32:
        raise ValueError("The AES-256-IGE IV must be 32 bytes.")
    if len(blocks) % 16:
        raise ValueError("The data length must be a multiple of 16 bytes.")


def encrypt_blocks(blocks: bytes, *, key: bytes, iv: bytes) -> bytes:
    """Encrypt whole blocks without adding padding or authentication."""
    _validate(blocks, key, iv)
    return _encrypt(blocks, key, iv)


def decrypt_blocks(ciphertext: bytes, *, key: bytes, iv: bytes) -> bytes:
    """Decrypt whole blocks without removing padding or authenticating them."""
    _validate(ciphertext, key, iv)
    return _decrypt(ciphertext, key, iv)
