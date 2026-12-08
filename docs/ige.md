# AES-256-IGE compatibility

Use this adapter only with an existing format that requires AES-256-IGE.
It processes raw blocks through `cryptg` and does not authenticate data.
Use [AES-GCM](aead.md) or [XChaCha20-Poly1305](xchacha.md) for new data formats.

Install the extra from the development checkout.

```bash
python -m pip install '.[ige]'
```

Save this as `example.py` and run `python example.py`. It prints `True`.
The fixed values below are test inputs, not production keys or IVs.

```python
from papilio_security.crypto.ige import decrypt_blocks, encrypt_blocks

blocks = b"0123456789ABCDEF"
key = bytes(range(32))
iv = bytes(range(32, 64))

ciphertext = encrypt_blocks(blocks, key=key, iv=iv)
print(decrypt_blocks(ciphertext, key=key, iv=iv) == blocks)
```

Supply a 32-byte key, a 32-byte IV, and data whose length is a multiple of
16 bytes. Invalid lengths raise `ValueError`. The functions neither add nor
remove padding. Aligned input has output of the same length, including empty
input.

Successful decryption does not prove that the ciphertext is authentic or
that the key and IV were correct. The caller implements the existing
protocol's padding, key derivation, and authentication checks. This is not
an MTProto implementation and does not handle Telegram message framing,
verification, or sessions.

[cryptg](https://github.com/cher-nov/cryptg)
· [Telegram's MTProto 2.0 specification](https://core.telegram.org/mtproto/description)
