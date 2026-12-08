# AES-SIV

Use AES-SIV when an existing format requires RFC 5297, or when deterministic
authenticated encryption is an intentional requirement. The same key,
plaintext, and ordered context produce the same ciphertext. That exposes
equality. Use [XChaCha20-Poly1305](xchacha.md) when you need ordinary
encryption with a fresh random nonce.

Install the extra from the development checkout.

```bash
python -m pip install '.[siv]'
```

Save this as `example.py` and run `python example.py`. It prints `True`.

```python
from papilio_security.crypto.siv import AesSivBox

key = AesSivBox.generate_key()
box = AesSivBox(key)
context = [b"archive-v1", b"account-42"]
ciphertext = box.encrypt(b"invoice", aad=context)
print(box.decrypt(ciphertext, aad=context) == b"invoice")
```

- Supply the same list of byte strings in the same order on both sides.
  Supply trusted context from the application. Wrong context, wrong keys,
  or modified ciphertext raise native `InvalidTag`.
- If the protocol uses nonce-based AES-SIV, put the nonce last in the list
  and store or transmit it separately. The box neither generates nor
  extracts a nonce. The output is the native SIV followed by ciphertext.
- The raw key contains two AES keys. `generate_key()` defaults to 512 bits
  and also accepts 256 or 384 bits. This is not the AES-GCM-SIV format.

[RFC 5297](https://www.rfc-editor.org/rfc/rfc5297)
· [Native authenticated encryption](https://cryptography.io/en/stable/hazmat/primitives/aead/#cryptography.hazmat.primitives.ciphers.aead.AESSIV)
